import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";


import { sameRegularFileSnapshot } from "../guard.js";
import { redactSensitiveText } from "../redact.js";
import type { OperationReceipt, OperationSummary } from "./types.js";
import { readStateJson, assertStateRecordKey, withStateRecordLock, writeStateJsonAtomic } from "../stateRecord.js";

export interface OperationStoreOptions {
  baseDir?: string;
  maxReceipts?: number;
}

const DEFAULT_RECEIPTS = 256;
const MAX_RECEIPT_BYTES = 16_384;
const MAX_RETIRED_KEYS = 8192;
const MAX_RETIRED_BYTES = 600_000;

function safeSegment(value: string, label: string): string {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$/.test(value) || value.endsWith(".")) throw new Error(`Invalid ${label}.`);
  return value;
}

function safeText(value: unknown, max = 240): string {
  const raw = String(value ?? "").replace(/[\r\n\0]+/g, " ").trim();
  if (/(?:api[_-]?key|token|secret|password|authorization)\s*[:=]/i.test(raw)) return "[redacted detail]";
  return redactSensitiveText(raw).slice(0, max);
}

function safePaths(values: string[] | undefined): string[] | undefined {
  if (!values?.length) return undefined;
  return values.slice(0, 64).map((value) => {
    const text = safeText(value, 512);
    if (path.isAbsolute(text) || path.win32.isAbsolute(text)) return "[absolute path omitted]";
    return text;
  });
}

// The per-field sanitize caps bound each field independently; their composed
// JSON can exceed the receipt byte bound, which would make writeStateJsonAtomic
// throw AFTER a fully verified operation completed (an unconfirmed-success
// receipt). Bound the composed summary instead: drop the heaviest display-only
// evidence with an explicit marker, then truncate the path list, never
// touching the structural fields.
function boundSummaryToBytes(summary: OperationSummary | undefined, maxBytes: number): OperationSummary | undefined {
  if (!summary) return undefined;
  const sizeOf = (value: OperationSummary): number => Buffer.byteLength(JSON.stringify(value), "utf8");
  let current = summary;
  const markDropped = (note: string | undefined, what: string): string =>
    safeText(`${note ? note + " " : ""}${what} omitted: receipt size bound.`, 240);
  for (const field of ["afterHashes", "beforeHashes"] as const) {
    if (sizeOf(current) <= maxBytes) return current;
    if (current[field] === undefined) continue;
    const { [field]: dropped, ...rest } = current;
    current = { ...rest, note: markDropped(rest.note, `Hash ${field === "beforeHashes" ? "pre" : "post"}-image`) } as OperationSummary;
  }
  let pathEntriesDropped = 0;
  while (sizeOf(current) > maxBytes && (current.paths?.length ?? 0) > 1) {
    pathEntriesDropped += 1;
    current = { ...current, paths: current.paths!.slice(0, -1) };
  }
  // A shrunk path list is a PREFIX of the affected set — without the marker an
  // operator reconciling the receipt reads it as complete (2027-01-02 audit).
  if (pathEntriesDropped > 0) {
    current = {
      ...current,
      note: markDropped(current.note, `${pathEntriesDropped} trailing path entr${pathEntriesDropped === 1 ? "y" : "ies"} of the affected list`)
    } as OperationSummary;
  }
  if (sizeOf(current) > maxBytes && current.paths?.length) {
    const { paths, ...rest } = current;
    current = { ...rest, note: markDropped(rest.note, "Path list") } as OperationSummary;
  }
  return current;
}
function safeHashes(values: Record<string, string> | undefined): Record<string, string> | undefined {
  if (!values) return undefined;
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(values).slice(0, 64)) {
    const safeKey = safeText(key, 512);
    if (path.isAbsolute(safeKey) || path.win32.isAbsolute(safeKey)) continue;
    if (/^[a-f0-9]{64}$/i.test(value)) out[safeKey] = value.toLowerCase();
  }
  return Object.keys(out).length ? out : undefined;
}

export function sanitizeOperationSummary(summary: OperationSummary | undefined): OperationSummary | undefined {
  if (!summary) return undefined;
  return {
    ...(safePaths(summary.paths) ? { paths: safePaths(summary.paths) } : {}),
    ...(Number.isFinite(summary.bytes) ? { bytes: Math.max(0, Math.floor(summary.bytes!)) } : {}),
    ...(Number.isFinite(summary.items) ? { items: Math.max(0, Math.floor(summary.items!)) } : {}),
    ...(Number.isFinite(summary.additions) ? { additions: Math.max(0, Math.floor(summary.additions!)) } : {}),
    ...(Number.isFinite(summary.deletions) ? { deletions: Math.max(0, Math.floor(summary.deletions!)) } : {}),
    ...(Number.isFinite(summary.durationMs) ? { durationMs: Math.max(0, Math.floor(summary.durationMs!)) } : {}),
    ...(Number.isFinite(summary.cleanupDurationMs) ? { cleanupDurationMs: Math.max(0, Math.floor(summary.cleanupDurationMs!)) } : {}),
    ...(Number.isFinite(summary.settleDurationMs) ? { settleDurationMs: Math.max(0, Math.floor(summary.settleDurationMs!)) } : {}),
    ...(summary.exitCode === null || Number.isInteger(summary.exitCode) ? { exitCode: summary.exitCode } : {}),
    ...(["normal", "timeout", "output_limit", "signal", "cancelled", "exit", "stopped", "shutdown", "spawn_error"].includes(summary.terminationReason ?? "") ? { terminationReason: summary.terminationReason } : {}),
    ...(summary.signal === null || (typeof summary.signal === "string" && /^SIG[A-Z0-9]{1,20}$/.test(summary.signal)) ? { signal: summary.signal } : {}),
    ...(typeof summary.exitObserved === "boolean" ? { exitObserved: summary.exitObserved } : {}),
    ...(typeof summary.cleanupUnverified === "boolean" ? { cleanupUnverified: summary.cleanupUnverified } : {}),
    ...(safeHashes(summary.beforeHashes) ? { beforeHashes: safeHashes(summary.beforeHashes) } : {}),
    ...(safeHashes(summary.afterHashes) ? { afterHashes: safeHashes(summary.afterHashes) } : {}),
    ...(summary.note ? { note: safeText(summary.note) } : {}),
    ...(summary.reason ? { reason: safeText(summary.reason, 120) } : {})
  };
}

function sanitizeReceipt(receipt: OperationReceipt): OperationReceipt {
  if (!["started", "completed", "failed"].includes(receipt.state) ||
      typeof receipt.kind !== "string" || !receipt.kind.trim() ||
      typeof receipt.startedAt !== "string" || !Number.isFinite(Date.parse(receipt.startedAt)) ||
      typeof receipt.updatedAt !== "string" || !Number.isFinite(Date.parse(receipt.updatedAt))) {
    throw new Error("Malformed operation receipt.");
  }
  if (receipt.workspaceRootIdentity !== undefined && (typeof receipt.workspaceRootIdentity !== "string" || !/^[a-f0-9]{64}$/.test(receipt.workspaceRootIdentity))) throw new Error("Invalid operation workspace root identity.");
  if (receipt.idempotencyKeyHash !== undefined && (typeof receipt.idempotencyKeyHash !== "string" || !/^[a-f0-9]{64}$/.test(receipt.idempotencyKeyHash))) throw new Error("Invalid operation idempotency hash.");
  if (receipt.intentHash !== undefined && (typeof receipt.intentHash !== "string" || !/^[a-f0-9]{64}$/.test(receipt.intentHash) || !receipt.idempotencyKeyHash)) throw new Error("Invalid operation intent hash.");
  return {
    schemaVersion: 1,
    id: safeSegment(receipt.id, "operation id"),
    workspaceId: safeSegment(receipt.workspaceId, "workspace id"),
    ...(receipt.workspaceRootIdentity !== undefined ? { workspaceRootIdentity: receipt.workspaceRootIdentity } : {}),
    kind: safeText(receipt.kind, 80),
    state: receipt.state,
    ...(receipt.idempotencyKeyHash ? { idempotencyKeyHash: receipt.idempotencyKeyHash } : {}),
    ...(receipt.intentHash ? { intentHash: receipt.intentHash } : {}),
    startedAt: receipt.startedAt,
    updatedAt: receipt.updatedAt,
    // The envelope needs headroom inside the same byte bound; reserving 4 KiB
    // for ids, timestamps and bounded error text (which safeText can render
    // multi-byte) keeps the composed receipt writable.
    ...(receipt.summary ? { summary: boundSummaryToBytes(sanitizeOperationSummary(receipt.summary), MAX_RECEIPT_BYTES - 4096) } : {}),
    ...(receipt.error ? { error: { code: safeText(receipt.error.code, 80), message: safeText(receipt.error.message, 480) } } : {})
  };
}
export class OperationStore {
  readonly baseDir: string;
  readonly maxReceipts: number;
  private readonly malformedReceipts = new Map<string, Set<string>>();

  constructor(options: OperationStoreOptions = {}) {
    this.baseDir = path.resolve(options.baseDir ?? path.join(os.homedir(), ".codexpro", "operations"));
    this.maxReceipts = Math.max(8, Math.min(2048, Math.floor(options.maxReceipts ?? DEFAULT_RECEIPTS)));
  }

  private workspaceDir(workspaceId: string): string {
    return path.join(this.baseDir, safeSegment(workspaceId, "workspace id"));
  }

  private malformedCandidates(workspaceId: string): Set<string> {
    const existing = this.malformedReceipts.get(workspaceId);
    if (existing) return existing;
    const created = new Set<string>();
    this.malformedReceipts.set(workspaceId, created);
    return created;
  }

  // Quarantine a receipt the strict inventory could not read: the bytes move
  // to a `.quarantined` sibling (excluded from every listing) instead of being
  // deleted, so evidence survives for inspection while later starts and saves
  // are no longer bricked by one corrupt file.
  private async quarantineMalformed(workspaceId: string): Promise<void> {
    const candidates = this.malformedCandidates(workspaceId);
    if (!candidates.size) return;
    const dir = this.workspaceDir(workspaceId);
    for (const name of [...candidates]) {
      try {
        // Healed, or vanished because another instance already quarantined
        // or removed it — either way this candidate is terminal.
        await this.get(workspaceId, name.slice(0, -5));
        candidates.delete(name);
        continue;
      } catch {
        // Still malformed — quarantine below.
      }
      try {
        await fsp.rename(path.join(dir, name), path.join(dir, `${name}.quarantined`));
        candidates.delete(name);
      } catch {
        // Vanished (already quarantined by another store instance) or
        // unrenamable; keep the candidate for the next save.
      }
    }
  }

  private receiptPath(workspaceId: string, id: string): string {
    return path.join(this.workspaceDir(workspaceId), `${safeSegment(id, "operation id")}.json`);
  }

  async transaction<T>(workspaceId: string, task: (save: (receipt: OperationReceipt) => Promise<OperationReceipt>) => Promise<T>): Promise<T> {
    return withStateRecordLock(path.join(this.workspaceDir(workspaceId), ".receipt.lock"), async (assertOwned) =>
      task(async receipt => {
        if (receipt.workspaceId !== workspaceId) throw new Error("Receipt transaction workspace mismatch.");
        await assertOwned();
        return this.saveLocked(receipt, assertOwned);
      }));
  }

  async save(receipt: OperationReceipt): Promise<OperationReceipt> {
    return this.transaction(receipt.workspaceId, save => save(receipt));
  }

  private async saveLocked(receipt: OperationReceipt, assertOwned: () => Promise<void>): Promise<OperationReceipt> {
    const safe = sanitizeReceipt(receipt);
    const target = this.receiptPath(safe.workspaceId, safe.id);
    await writeStateJsonAtomic(target, safe, MAX_RECEIPT_BYTES, assertOwned);
    await this.prune(safe.workspaceId, safe.id, assertOwned);
    return safe;
  }

  private retiredPath(workspaceId: string): string {
    return path.join(this.workspaceDir(workspaceId), ".retired-keys");
  }

  private async retiredKeys(workspaceId: string): Promise<string[]> {
    let value: unknown;
    try { value = await readStateJson(this.retiredPath(workspaceId), MAX_RETIRED_BYTES); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw error;
    }
    if (!Array.isArray(value) || value.length > MAX_RETIRED_KEYS ||
        value.some(key => typeof key !== "string" || !/^[a-f0-9]{64}$/.test(key))) {
      throw new Error("Malformed retired operation key evidence; reconcile before retrying.");
    }
    return value;
  }

  async get(workspaceId: string, id: string): Promise<OperationReceipt | null> {
    try {
      const value = await readStateJson(this.receiptPath(workspaceId, id), MAX_RECEIPT_BYTES);
      assertStateRecordKey(value, id, workspaceId);
      const receipt = value as OperationReceipt;
      if (!["started", "completed", "failed"].includes(receipt.state) || typeof receipt.updatedAt !== "string" || !Number.isFinite(Date.parse(receipt.updatedAt))) throw new Error("Malformed operation receipt.");
      return sanitizeReceipt(receipt);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw error;
    }
  }
  async list(workspaceId: string, strict = false): Promise<OperationReceipt[]> {
    const dir = this.workspaceDir(workspaceId);
    let names: string[];
    try { names = await fsp.readdir(dir); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw error;
    }
    const receipts: OperationReceipt[] = [];
    for (const name of names) {
      if (!name.endsWith(".json")) continue;
      try {
        const receipt = await this.get(workspaceId, name.slice(0, -5));
        if (receipt) receipts.push(receipt);
        else if (strict) throw new Error("Operation receipt disappeared during inventory; reconcile before retrying.");
      } catch (error) {
        if (strict) {
          // Name the offending file so the operator can reconcile or remove
          // it; the next save's prune quarantines it (renamed, never
          // deleted) so one corrupt file cannot brick operation starts
          // indefinitely.
          this.malformedCandidates(workspaceId).add(name);
          throw new Error(`Operation receipt ${name} could not be inventoried (${(error as Error).message}); reconcile or remove the file before retrying.`);
        }
      }
    }
    return receipts.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  }

  async findByIdempotencyHash(workspaceId: string, kind: string, hash: string, inventory?: OperationReceipt[]): Promise<OperationReceipt | null> {
    const receipts = inventory ?? await this.list(workspaceId, true);
    const matches = receipts.filter(receipt => receipt.kind === kind && receipt.idempotencyKeyHash === hash);
    if (matches.length > 1) throw new Error("Conflicting idempotency receipts; reconcile the original operations before retrying.");
    if (matches.length) return matches[0];
    if ((await this.retiredKeys(workspaceId)).includes(hash)) {
      throw new Error("Idempotency receipt expired; original retry key is retired. Reconcile the original operation before using a new key.");
    }
    return null;
  }

  private async prune(workspaceId: string, savedId: string, assertOwned: () => Promise<void>): Promise<void> {
    // Heal previously inventoried malformed receipts first (renamed, not
    // deleted), so a corrupt file bricks at most one strict start per store
    // instance and evidence stays inspectable.
    await this.quarantineMalformed(workspaceId);
    // Cheap pre-check: eviction is only possible when the workspace holds
    // more receipts than the cap, so skip the full inventory (a readdir plus
    // a read/parse of every receipt) while at or under it. Terminal receipts
    // can never exceed the total file count, so the outcome is identical.
    const dir = this.workspaceDir(workspaceId);
    let names: string[];
    try { names = await fsp.readdir(dir); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
      throw error;
    }
    if (names.filter(name => name.endsWith(".json")).length <= this.maxReceipts) return;
    // Never evict unfinished evidence. The terminal limit is independent of
    // started receipts (which may represent interrupted, uncertain mutations).
    const receipts = (await this.list(workspaceId)).filter(receipt => receipt.state !== "started");
    receipts.sort((a, b) => Number(b.id === savedId) - Number(a.id === savedId) || b.updatedAt.localeCompare(a.updatedAt));
    const excess = receipts.slice(this.maxReceipts);
    if (!excess.length) return;
    const keys = [...excess].reverse().flatMap(receipt => receipt.idempotencyKeyHash ? [receipt.idempotencyKeyHash] : []);
    if (keys.length) {
      const retired = [...new Set([...(await this.retiredKeys(workspaceId)), ...keys])].slice(-MAX_RETIRED_KEYS);
      await writeStateJsonAtomic(this.retiredPath(workspaceId), retired, MAX_RETIRED_BYTES, assertOwned);
    }
    for (const receipt of excess) {
      await assertOwned();
      const target = this.receiptPath(workspaceId, receipt.id);
      const before = await fsp.lstat(target, { bigint: true });
      const current = await this.get(workspaceId, receipt.id);
      if (current?.state === "started" || !current || JSON.stringify(current) !== JSON.stringify(receipt) ||
          before.nlink !== 1n || !sameRegularFileSnapshot(before, await fsp.lstat(target, { bigint: true }))) continue;
      await fsp.unlink(target);
    }
  }
}
