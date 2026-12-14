import fsp from "node:fs/promises";
import path from "node:path";
import { createHash } from "node:crypto";
import { captureWorkspaceRootIdentity, assertWorkspaceRootIdentity, sameRegularFileSnapshot } from "../guard.js";
import { writeGuardedFile } from "../fsOps.js";
import type { FileCheckpoint, CheckpointFileState } from "./types.js";
import { readStateJson, assertStateRecordKey, readBoundedRegularFile, withStateRecordLock, writeStateJsonAtomic } from "../stateRecord.js";

export interface CheckpointStoreOptions {
  baseDir: string;
  maxCheckpoints: number;
  maxBytes: number;
}

function safeId(value: string, label: string): string {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$/.test(value) || value.endsWith(".")) throw new Error(`Invalid ${label}.`);
  return value;
}

const SHA = /^[a-f0-9]{64}$/;
function validRelative(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && !value.includes("\0") && !path.isAbsolute(value) && !path.win32.isAbsolute(value) && !/^[A-Za-z]:/.test(value) &&
    !value.split(/[\\/]/).includes("..");
}
function validFileState(state: CheckpointFileState, sha: string | null): boolean {
  if (!state || !validRelative(state.canonicalPath) || !validRelative(state.parentPath) || typeof state.parentIdentity !== "string" || !SHA.test(state.parentIdentity)) return false;
  return sha === null ? state.fileIdentity === null && state.mode === null && state.links === null
    : typeof state.fileIdentity === "string" && SHA.test(state.fileIdentity) && Number.isInteger(state.mode) &&
      state.mode! >= 0 && state.mode! <= 0o777 && typeof state.links === "string" && /^[1-9][0-9]*$/.test(state.links);
}
function validateCheckpoint(record: FileCheckpoint): void {
  if (!["captured", "finalized", "restored"].includes(record.state) || !Array.isArray(record.entries) ||
      typeof record.createdAt !== "string" || !Number.isFinite(Date.parse(record.createdAt))) throw new Error("Malformed checkpoint record.");
  for (const entry of record.entries) {
    if (!entry || !validRelative(entry.path) || ![entry.beforeSha256, entry.afterSha256].every(sha => sha === null || typeof sha === "string" && SHA.test(sha)) ||
        entry.beforeBlobSha256 !== entry.beforeSha256 ||
        (entry.beforeState !== undefined && !validFileState(entry.beforeState, entry.beforeSha256)) ||
        (entry.afterState !== undefined && !validFileState(entry.afterState, entry.afterSha256))) throw new Error("Malformed checkpoint entry.");
  }
}
export class CheckpointStore {
  readonly baseDir: string;
  readonly maxCheckpoints: number;
  readonly maxBytes: number;
  constructor(options: Partial<CheckpointStoreOptions> = {}) {
    this.baseDir = path.resolve(options.baseDir ?? path.join(process.env.HOME ?? process.env.USERPROFILE ?? ".", ".codexpro", "checkpoints"));
    this.maxCheckpoints = Math.max(8, Math.min(2048, Math.floor(options.maxCheckpoints ?? 256)));
    this.maxBytes = Math.max(64_000, Math.min(200_000_000, Math.floor(options.maxBytes ?? 20_000_000)));
  }
  private workspaceDir(workspaceId: string): string { return path.join(this.baseDir, "records", safeId(workspaceId, "workspace id")); }
  private recordPath(workspaceId: string, id: string): string { return path.join(this.workspaceDir(workspaceId), `${safeId(id, "checkpoint id")}.json`); }
  blobPath(sha256: string): string {
    if (typeof sha256 !== "string" || !/^[a-f0-9]{64}$/.test(sha256)) throw new Error("Invalid blob hash.");
    return path.join(this.baseDir, "blobs", sha256);
  }
  private async putBlob(sha256: string, bytes: Buffer, assertOwned: () => Promise<void>): Promise<boolean> {
    if (bytes.length > this.maxBytes) throw new Error("Checkpoint preimage exceeds checkpoint byte limit.");
    if (createHash("sha256").update(bytes).digest("hex") !== sha256) throw new Error("Checkpoint blob integrity failed.");
    const target = this.blobPath(sha256);
    await fsp.mkdir(path.dirname(target), { recursive: true, mode: 0o700 });
    const directory = { root: path.dirname(target) };
    const identity = captureWorkspaceRootIdentity(directory);
    try { await this.readBlob(sha256); return false; }
    catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
    try {
      await writeGuardedFile(target, bytes, undefined, "checkpoint blob", async () => {
        await assertOwned();
        assertWorkspaceRootIdentity(directory, identity);
      }, undefined, 0o600);
      return true;
    }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      await this.readBlob(sha256);
      return false;
    }
  }
  async readBlob(sha256: string, maxBytes = this.maxBytes): Promise<Buffer> {
    const target = this.blobPath(sha256);
    const directory = { root: path.dirname(target) };
    const identity = captureWorkspaceRootIdentity(directory);
    const { bytes, stat } = await readBoundedRegularFile(target, Math.min(maxBytes, this.maxBytes));
    assertWorkspaceRootIdentity(directory, identity);
    if (stat.nlink !== 1n || createHash("sha256").update(bytes).digest("hex") !== sha256) throw new Error("Checkpoint blob integrity failed.");
    return bytes;
  }
  async transaction<T>(workspaceId: string, task: (save: (checkpoint: FileCheckpoint) => Promise<FileCheckpoint>) => Promise<T>): Promise<T> {
    return withStateRecordLock(path.join(this.workspaceDir(workspaceId), ".checkpoint.lock"), async assertOwned =>
      task(async checkpoint => {
        if (checkpoint.workspaceId !== workspaceId) throw new Error("Checkpoint transaction workspace mismatch.");
        await assertOwned();
        return this.saveLocked(checkpoint, assertOwned);
      }));
  }
  async save(checkpoint: FileCheckpoint): Promise<FileCheckpoint> {
    return this.transaction(checkpoint.workspaceId, save => save(checkpoint));
  }
  async capture(checkpoint: FileCheckpoint, blobs: ReadonlyMap<string, Buffer>): Promise<FileCheckpoint> {
    if (checkpoint.state !== "captured") throw new Error("Only unfinished checkpoints may be captured.");
    return withStateRecordLock(path.join(this.workspaceDir(checkpoint.workspaceId), ".checkpoint.lock"), assertOwned =>
      this.saveLocked(checkpoint, assertOwned, blobs));
  }
  private refs(record: FileCheckpoint): string[] {
    return [...new Set(record.entries.flatMap(entry => entry.beforeBlobSha256 ? [entry.beforeBlobSha256] : []))].sort();
  }
  // A blob claim spans its reference publication, not the actual workspace
  // mutation. Other workspaces using unrelated preimages do not share a lock.
  private async withBlobClaims<T>(hashes: string[], task: (verify: () => Promise<void>, verifyBlob: (sha: string) => Promise<void>) => Promise<T>): Promise<T> {
    const keys = [...new Set(hashes)].sort();
    const checks = new Map<string, () => Promise<void>>();
    const acquire = async (index: number): Promise<T> => {
      if (index === keys.length) return task(async () => { for (const verify of checks.values()) await verify(); }, async sha => {
        const verify = checks.get(sha);
        if (!verify) throw new Error("Checkpoint blob claim is missing.");
        await verify();
      });
      const sha = keys[index];
      this.blobPath(sha);
      return withStateRecordLock(path.join(this.baseDir, "blob-locks", sha + ".lock"), async verify => {
        checks.set(sha, verify);
        try { return await acquire(index + 1); } finally { checks.delete(sha); }
      });
    };
    return acquire(0);
  }
  private async saveLocked(checkpoint: FileCheckpoint, assertOwned: () => Promise<void>, blobs?: ReadonlyMap<string, Buffer>): Promise<FileCheckpoint> {
    validateCheckpoint(checkpoint);
    const target = this.recordPath(checkpoint.workspaceId, checkpoint.id);
    const previous = await this.get(checkpoint.workspaceId, checkpoint.id);
    const refs = this.refs(checkpoint);
    if (blobs && (previous || blobs.size !== refs.length || refs.some(sha => !blobs.has(sha)))) throw new Error("Checkpoint capture preimage inventory does not match the record.");
    if (previous && JSON.stringify(this.refs(previous)) !== JSON.stringify(refs)) throw new Error("Checkpoint preimage references cannot change.");
    if (checkpoint.state === "captured" && !previous) {
      const active = (await this.list(checkpoint.workspaceId, true)).filter(record => record.state === "captured");
      if (active.length >= this.maxCheckpoints) throw new Error("Unfinished checkpoint capacity reached; reconcile existing captures before retrying.");
    }
    if (Buffer.byteLength(JSON.stringify(checkpoint) + "\n", "utf8") > 128_000) throw new Error("Checkpoint metadata exceeds bounded storage limit.");
    const created: string[] = [];
    try {
      if (previous) await writeStateJsonAtomic(target, checkpoint, 128_000, assertOwned);
      else await this.withBlobClaims(refs, async (verify, verifyBlob) => {
        for (const sha of refs) {
          if (blobs) {
            if (await this.putBlob(sha, blobs.get(sha)!, () => verifyBlob(sha))) created.push(sha);
          } else await this.readBlob(sha);
        }
        await writeStateJsonAtomic(target, checkpoint, 128_000, async () => { await assertOwned(); await verify(); });
      });
    } catch (error) {
      // Only candidates created by this attempt, never a broad orphan sweep.
      await this.collect(created);
      throw error;
    }
    try {
      await this.collect(await this.prune(checkpoint.workspaceId, checkpoint.id, assertOwned));
    } catch {
      console.warn("[codexpro] Checkpoint metadata was saved; retention deferred because record ownership could not be verified.");
    }
    return checkpoint;
  }

  private async referencedCandidates(candidates: Set<string>): Promise<Set<string>> {
    const root = { root: path.join(this.baseDir, "records") };
    const identity = captureWorkspaceRootIdentity(root);
    const referenced = new Set<string>();
    const deadline = Date.now() + 5000;
    let visited = 0;
    const budget = () => {
      if (++visited > 20_000 || Date.now() >= deadline) throw new Error("Checkpoint reference inventory exceeded bounded scan.");
    };
    for await (const workspaceEntry of await fsp.opendir(root.root)) {
      budget();
      if (!workspaceEntry.isDirectory() || workspaceEntry.isSymbolicLink()) throw new Error("Unverified checkpoint workspace inventory.");
      const workspaceId = safeId(workspaceEntry.name, "workspace id");
      const directory = { root: this.workspaceDir(workspaceId) };
      const directoryIdentity = captureWorkspaceRootIdentity(directory);
      for await (const entry of await fsp.opendir(directory.root)) {
        budget();
        if (!entry.name.endsWith(".json")) continue;
        if (!entry.isFile() || entry.isSymbolicLink()) throw new Error("Unverified checkpoint reference record.");
        const record = await this.get(workspaceId, entry.name.slice(0, -5));
        if (!record) throw new Error("Checkpoint reference disappeared during inventory.");
        for (const sha of this.refs(record)) if (candidates.has(sha)) referenced.add(sha);
      }
      assertWorkspaceRootIdentity(directory, directoryIdentity);
    }
    assertWorkspaceRootIdentity(root, identity);
    return referenced;
  }
  private async collect(hashes: string[]): Promise<void> {
    if (!hashes.length) return;
    try {
      await this.withBlobClaims(hashes, async (_verify, verifyBlob) => {
        const candidates = new Set(hashes);
        const referenced = await this.referencedCandidates(candidates);
        const directory = { root: path.join(this.baseDir, "blobs") };
        const identity = captureWorkspaceRootIdentity(directory);
        for (const sha of candidates) {
          if (referenced.has(sha)) continue;
          const target = this.blobPath(sha);
          let snapshot;
          try { snapshot = await readBoundedRegularFile(target, this.maxBytes); }
          catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") continue; throw error; }
          if (snapshot.stat.nlink !== 1n || createHash("sha256").update(snapshot.bytes).digest("hex") !== sha) throw new Error("Unverified checkpoint blob.");
          await verifyBlob(sha);
          assertWorkspaceRootIdentity(directory, identity);
          if (!sameRegularFileSnapshot(snapshot.stat, await fsp.lstat(target, { bigint: true }))) throw new Error("Checkpoint blob changed during retention.");
          await fsp.unlink(target);
        }
      });
    } catch {
      console.warn("[codexpro] Checkpoint blob retention deferred because references or ownership could not be verified.");
    }
  }
  async get(workspaceId: string, id: string): Promise<FileCheckpoint | null> {
    try {
      const value = await readStateJson(this.recordPath(workspaceId, id), 128_000);
      assertStateRecordKey(value, id, workspaceId);
      const record = value as FileCheckpoint;
      validateCheckpoint(record);
      return record;
    }
    catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return null; throw error; }
  }
  private async list(workspaceId: string, strict = false): Promise<FileCheckpoint[]> {
    const dir = this.workspaceDir(workspaceId);
    let names: string[];
    try { names = await fsp.readdir(dir); }
    catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return []; throw error; }
    const records: FileCheckpoint[] = [];
    for (const name of names) {
      if (!name.endsWith(".json")) continue;
      try {
        const record = await this.get(workspaceId, name.slice(0, -5));
        if (record) records.push(record);
        else if (strict) throw new Error("Checkpoint record disappeared during inventory.");
      } catch (error) { if (strict) throw error; }
    }
    return records;
  }
  private async prune(workspaceId: string, savedId: string, assertOwned: () => Promise<void>): Promise<string[]> {
    const candidates: string[] = [];
    const records = (await this.list(workspaceId)).filter(record => record.state !== "captured");
    records.sort((a,b) => Number(b.id === savedId) - Number(a.id === savedId) || b.createdAt.localeCompare(a.createdAt));
    for (const record of records.slice(this.maxCheckpoints)) {
      await assertOwned();
      const target = this.recordPath(workspaceId, record.id);
      const before = await fsp.lstat(target, { bigint: true });
      const current = await this.get(workspaceId, record.id);
      if (!current || current.state === "captured" || JSON.stringify(current) !== JSON.stringify(record) ||
          before.nlink !== 1n || !sameRegularFileSnapshot(before, await fsp.lstat(target, { bigint: true }))) continue;
      await fsp.unlink(target);
      candidates.push(...this.refs(record));
    }
    return candidates;
  }
}
