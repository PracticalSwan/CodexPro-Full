import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { randomBytes } from "node:crypto";
import type { GoalRecord } from "./types.js";
import type { CodexProConfig } from "../config.js";
import { validateAbsoluteWorkspaceRoot, sameRegularFileSnapshot, captureWorkspaceRootIdentity, assertWorkspaceRootIdentity } from "../guard.js";
import { processStartIdentity } from "../processIdentity.js";
import { readStateJson, assertStateRecordKey, readBoundedRegularFile, withStateRecordLock, writeStateJsonAtomic } from "../stateRecord.js";

const MAX_GOAL_BYTES = 256 * 1024;
function safeId(value: string): string {
  if (typeof value !== "string" || !/^goal_[A-Za-z0-9-]{1,80}$/.test(value)) throw new Error("Invalid goal id.");
  return value;
}
function pidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; } catch (error) { return (error as NodeJS.ErrnoException).code !== "ESRCH"; }
}
async function delay(ms: number): Promise<void> { await new Promise((resolve) => setTimeout(resolve, ms)); }
const WINDOWS_RENAME_RETRY_CODES = new Set(["EPERM", "EACCES", "EBUSY"]);
async function replaceFileAtomic(temp: string, target: string): Promise<void> {
  // Busy Windows runners can retain an exclusive/AV lock beyond the original ~1s retry window.
  const attempts = process.platform === "win32" ? 30 : 1;
  const retryUntil = Date.now() + 5_000;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    try { await fsp.rename(temp, target); return; }
    catch (error) {
      const code = (error as NodeJS.ErrnoException).code ?? "";
      if (attempt + 1 >= attempts || process.platform !== "win32" || !WINDOWS_RENAME_RETRY_CODES.has(code) || Date.now() >= retryUntil) throw error;
      await delay(Math.min(250, 25 * (attempt + 1), Math.max(1, retryUntil - Date.now())));
    }
  }
}

export interface GoalStoreOptions { baseDir: string; maxGoals?: number; lockTimeoutMs?: number; probe?: GoalOwnerProbe; }
export interface GoalOwnerProbe { alive(pid: number): boolean; startIdentity(pid: number): string | null; }
interface GoalLockOwner { pid?: number; at?: string; startKey?: string }
// The scheduler releases its claim through the returned function; it also passes the claim's
// assertOwned to every record update, so a replaced execution can never write Goal state.
export type GoalSchedulerClaim = (() => Promise<void>) & { assertOwned(): Promise<void> };

// A claim held by a live PID is abandoned only when that PID now belongs to a different
// process. Claims younger than the grace window are never probed for identity.
const LOCK_IDENTITY_GRACE_MS = 2_000;
const LOCK_IDENTITY_INTERVAL_MS = 500;

export class GoalOwnershipLostError extends Error {
  constructor(id: string) {
    super(`Goal scheduler ownership changed for ${id}; the claim now belongs to another execution.`);
    this.name = "GoalOwnershipLostError";
  }
}
export class GoalStore {
  readonly baseDir: string;
  readonly maxGoals: number;
  private readonly lockTimeoutMs: number;
  private readonly probe: GoalOwnerProbe;
  private selfStartKey: string | null | undefined;
  constructor(options: GoalStoreOptions) {
    this.baseDir = path.resolve(options.baseDir);
    this.maxGoals = Math.max(1, Math.min(1024, Math.floor(options.maxGoals ?? 128)));
    this.lockTimeoutMs = Math.max(1, Math.floor(options.lockTimeoutMs ?? 10_000));
    this.probe = options.probe ?? { alive: pidAlive, startIdentity: processStartIdentity };
  }
  private recordsDir(): string { return path.join(this.baseDir, "records"); }
  private runtimeDir(): string { return path.join(this.baseDir, "runtime"); }
  private recordPath(id: string): string { return path.join(this.recordsDir(), `${safeId(id)}.json`); }
  private runtimePath(id: string): string { return path.join(this.runtimeDir(), `${safeId(id)}.json`); }
  private editLockDir(id: string): string { return path.join(this.baseDir, "locks", `${safeId(id)}.edit.lock`); }
  worktreeDir(id: string): string { return path.join(this.baseDir, "worktrees", safeId(id)); }
  schedulerLockPath(id: string): string { return path.join(this.baseDir, "locks", `${safeId(id)}.scheduler.lock`); }

  private async ensureDirs(): Promise<void> {
    await Promise.all([
      fsp.mkdir(this.recordsDir(), { recursive: true, mode: 0o700 }),
      fsp.mkdir(this.runtimeDir(), { recursive: true, mode: 0o700 }),
      fsp.mkdir(path.join(this.baseDir, "locks"), { recursive: true, mode: 0o700 }),
      fsp.mkdir(path.join(this.baseDir, "worktrees"), { recursive: true, mode: 0o700 })
    ]);
  }

  async save(record: GoalRecord): Promise<GoalRecord> {
    await this.ensureDirs();
    const json = `${JSON.stringify(record)}\n`;
    if (Buffer.byteLength(json, "utf8") > MAX_GOAL_BYTES) throw new Error("Goal record exceeded bounded storage limit.");
    const target = this.recordPath(record.id);
    const temp = `${target}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
    await fsp.writeFile(temp, json, { encoding: "utf8", mode: 0o600 });
    try { await replaceFileAtomic(temp, target); }
    catch (error) { await fsp.rm(temp, { force: true }).catch(() => undefined); throw error; }
    await this.prune();
    return record;
  }

  async get(id: string): Promise<GoalRecord | null> {
    try {
      const value = await readStateJson(this.recordPath(id), MAX_GOAL_BYTES);
      assertStateRecordKey(value, id);
      const record = value as GoalRecord;
      validateAbsoluteWorkspaceRoot(record.workspaceRoot);
      if (typeof record.workspaceId !== "string" || !record.workspaceId || typeof record.updatedAt !== "string" || !Number.isFinite(Date.parse(record.updatedAt)) || !Array.isArray(record.tasks)) throw new Error("Malformed Goal record.");
      if (record.isolation) validateAbsoluteWorkspaceRoot(record.isolation.root);
      return record;
    }
    catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return null; throw error; }
  }

  async require(id: string): Promise<GoalRecord> {
    // Defensive local bound: every join site already applies safeId; assert it
    // here too so no caller can reach an unvalidated id past this entry.
    safeId(id); const record = await this.get(id); if (!record) throw new Error(`Unknown goal id: ${id}`); return record;
  }

  async saveRuntime(id: string, config: CodexProConfig): Promise<void> {
    await this.ensureDirs();
    const safe: CodexProConfig = { ...config, authToken: undefined, requireHttpToken: false, bashSessionId: undefined, requireBashSession: false, toolCards: false, connectionTest: false, allowGitPush: false, codeGraphEnabled: false, lspEnabled: false, artifactExportEnabled: false, codexSessions: "off" };
    const json = `${JSON.stringify(safe)}\n`;
    if (Buffer.byteLength(json, "utf8") > MAX_GOAL_BYTES) throw new Error("Goal runtime snapshot exceeded bounded storage limit.");
    const target=this.runtimePath(id), temp=`${target}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
    await fsp.writeFile(temp,json,{encoding:"utf8",mode:0o600});
    try { await replaceFileAtomic(temp,target); } catch(error) { await fsp.rm(temp,{force:true}).catch(()=>undefined); throw error; }
  }

  async readRuntime(id: string): Promise<CodexProConfig> {
    return await readStateJson(this.runtimePath(id), MAX_GOAL_BYTES) as CodexProConfig;
  }

  async list(workspaceId?: string): Promise<GoalRecord[]> {
    await this.ensureDirs(); let names: string[] = [];
    try { names = await fsp.readdir(this.recordsDir()); } catch {}
    const records: GoalRecord[] = [];
    for (const name of names.filter((value) => value.endsWith(".json")).slice(0, this.maxGoals * 2)) {
      try { const record = await this.require(name.slice(0, -5)); if (!workspaceId || record.workspaceId === workspaceId) records.push(record); } catch {}
    }
    return records.sort((a,b) => b.updatedAt.localeCompare(a.updatedAt)).slice(0, this.maxGoals);
  }

  // Pending Goals are never pruned, so admission relies on this count to keep the store bounded.
  async countPending(): Promise<number> {
    let names: string[] = []; try { names = await fsp.readdir(this.recordsDir()); } catch { return 0; }
    let pending = 0;
    for (const name of names.filter((value) => value.endsWith(".json"))) {
      try { if (["proposed", "approved"].includes((await this.require(name.slice(0, -5))).state)) pending += 1; } catch {}
    }
    return pending;
  }

  async update(id: string, mutate: (record: GoalRecord) => GoalRecord | Promise<GoalRecord>, assertOwnership?: () => Promise<void>): Promise<GoalRecord> {
    return this.withRecordLock(id, async (assertEditOwned) => {
      const assertOwned = async () => { await assertEditOwned(); if (assertOwnership) await assertOwnership(); };
      // A running scheduler writes only while its claim is current, so a replaced execution
      // never overwrites the state of the one that superseded it.
      await assertOwned();
      const current = await this.require(id);
      const next = await mutate(structuredClone(current));
      await assertOwned();
      assertStateRecordKey(next, current.id, current.workspaceId);
      if (next.workspaceRoot !== current.workspaceRoot || next.workspaceRootIdentity !== current.workspaceRootIdentity) throw new Error("Goal workspace identity cannot change during update.");
      next.updatedAt = new Date().toISOString();
      await writeStateJsonAtomic(this.recordPath(id), next, MAX_GOAL_BYTES, assertOwned);
      try { await this.prune(); } catch (error) { throw new Error(`Goal ${id} record was persisted, but pruning failed; reconcile before retrying.`, { cause: error }); }
      return next;
    });
  }

  private ownStartKey(): string | null {
    // Resolving the calling process costs one OS probe; reuse it for the store lifetime.
    if (this.selfStartKey === undefined) this.selfStartKey = this.probe.startIdentity(process.pid);
    return this.selfStartKey;
  }
  private lockOwner(value: unknown): GoalLockOwner {
    return value && typeof value === "object" ? value as GoalLockOwner : {};
  }
  // An unreadable claim is never stolen. A live PID is live unless its recorded start
  // identity no longer matches: the original owner exited and the PID was reused.
  private ownerIsLive(owner: GoalLockOwner, probed: { at: number }, now: number): boolean {
    const pid = owner.pid;
    if (typeof pid !== "number" || !Number.isInteger(pid) || pid <= 0) return true;
    if (!this.probe.alive(pid)) return false;
    if (typeof owner.startKey !== "string" || !owner.startKey) return true;
    const createdAt = Date.parse(owner.at ?? "");
    if ((Number.isFinite(createdAt) && now - createdAt < LOCK_IDENTITY_GRACE_MS) || now < probed.at) return true;
    probed.at = now + LOCK_IDENTITY_INTERVAL_MS;
    const current = this.probe.startIdentity(pid);
    return current === null || current === owner.startKey;
  }

  private async withRecordLock<T>(id: string, task: (assertOwned: () => Promise<void>) => Promise<T>): Promise<T> {
    await this.ensureDirs();
    const lockDir = this.editLockDir(id), ownerPath = path.join(lockDir, "owner.json");
    const admission = lockDir + ".admission";
    const directory = { root: lockDir };
    const deadline = Date.now() + this.lockTimeoutMs;
    const startKey = this.ownStartKey();
    if (!startKey) throw new Error("Goal record lock process identity is unavailable.");
    // Only short admission/release transactions are serialized; the actual
    // record mutation runs under the independently attested edit claim.
    let claim: { identity: string; stat: fs.BigIntStats } | undefined;
    const assertClaim = async (identity: string, stat: fs.BigIntStats) => {
      assertWorkspaceRootIdentity(directory, identity);
      const entries = await fsp.readdir(lockDir);
      if (entries.length !== 1 || entries[0] !== "owner.json" || stat.nlink !== 1n ||
          !sameRegularFileSnapshot(stat, await fsp.lstat(ownerPath, { bigint: true })))
        throw new GoalOwnershipLostError(id);
      assertWorkspaceRootIdentity(directory, identity);
    };
    const removeClaim = async (identity: string, stat: fs.BigIntStats, verify: () => Promise<void>) => {
      await verify();
      await assertClaim(identity, stat);
      await fsp.unlink(ownerPath);
      await verify();
      assertWorkspaceRootIdentity(directory, identity);
      await fsp.rmdir(lockDir); // Never recursively remove an unverified claim.
    };
    while (!claim) {
      claim = await withStateRecordLock(admission, async verify => {
        await verify();
        try { await fsp.mkdir(lockDir, { mode: 0o700 }); }
        catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
          let snapshot: { bytes: Buffer; stat: fs.BigIntStats }, identity: string, owner: GoalLockOwner;
          try {
            identity = captureWorkspaceRootIdentity(directory);
            snapshot = await readBoundedRegularFile(ownerPath, 16_384);
            owner = this.lockOwner(JSON.parse(snapshot.bytes.toString("utf8")));
          } catch { return undefined; }
          if (!Number.isInteger(owner.pid) || owner.pid! <= 0 || typeof owner.startKey !== "string" ||
              !owner.startKey || !Number.isFinite(Date.parse(owner.at ?? "")) ||
              this.ownerIsLive(owner, { at: 0 }, Date.now())) return undefined;
          await removeClaim(identity, snapshot.stat, verify);
          await verify();
          await fsp.mkdir(lockDir, { mode: 0o700 });
        }
        const identity = captureWorkspaceRootIdentity(directory);
        const handle = await fsp.open(ownerPath, "wx", 0o600);
        let stat: fs.BigIntStats;
        try {
          await handle.writeFile(JSON.stringify({ pid: process.pid, at: new Date().toISOString(), startKey, nonce: randomBytes(16).toString("hex") }));
          await handle.sync();
          stat = await handle.stat({ bigint: true });
        } finally { await handle.close(); }
        await verify();
        await assertClaim(identity, stat);
        return { identity, stat };
      });
      if (!claim) {
        if (Date.now() >= deadline) throw new Error(`Goal record lock is busy: ${id}`);
        await delay(25);
      }
    }
    const owned = claim;
    const assertOwned = () => assertClaim(owned.identity, owned.stat);
    const release = () => withStateRecordLock(admission, verify => removeClaim(owned.identity, owned.stat, verify));
    let result: T;
    try {
      await assertOwned();
      result = await task(assertOwned);
    } catch (error) {
      try { await release(); }
      catch (cleanup) { if (error instanceof Error && error.cause === undefined) error.cause = cleanup; }
      throw error;
    }
    try { await release(); }
    catch (error) { throw new Error(`Goal ${id} record update completed, but lock release could not be verified; reconcile persisted state before retrying.`, { cause: error }); }
    return result;
  }

  async acquireScheduler(id: string): Promise<GoalSchedulerClaim> {
    await this.ensureDirs();
    const target = this.schedulerLockPath(id);
    return withStateRecordLock(`${target}.admission`, verify => this.acquireSchedulerLocked(id, verify));
  }

  private async acquireSchedulerLocked(id: string, verify: () => Promise<void>): Promise<GoalSchedulerClaim> {
    const target = this.schedulerLockPath(id);
    const startKey = this.ownStartKey();
    if (!startKey) throw new Error("Goal scheduler process identity is unavailable.");
    const claimText = `${JSON.stringify({ pid: process.pid, at: new Date().toISOString(), ...(startKey ? { startKey } : {}) })}\n`;
    await verify();
    let handle: Awaited<ReturnType<typeof fsp.open>>;
    try { handle = await fsp.open(target, "wx", 0o600); }
    catch (error) {
      const code = (error as NodeJS.ErrnoException).code ?? "";
      if (code !== "EEXIST" && !(process.platform === "win32" && WINDOWS_RENAME_RETRY_CODES.has(code))) throw error;
      const snapshot = await readBoundedRegularFile(target, 16_384);
      let owner: GoalLockOwner | undefined;
      try { owner = this.lockOwner(JSON.parse(snapshot.bytes.toString("utf8"))); } catch { owner = undefined; }
      // Age alone never establishes abandonment. Serialize recovery with other
      // cooperating contenders and revalidate the exact observed file.
      const live = !owner || !Number.isInteger(owner.pid) || owner.pid! <= 0 ||
        typeof owner.startKey !== "string" || !owner.startKey || !Number.isFinite(Date.parse(owner.at ?? "")) ||
        this.ownerIsLive(owner, { at: 0 }, Date.now());
      if (live || snapshot.stat.nlink !== 1n) throw new Error(`Goal scheduler already has a live owner or unverified claim: ${id}`);
      await verify();
      if (!sameRegularFileSnapshot(snapshot.stat, await fsp.lstat(target, { bigint: true }))) throw new GoalOwnershipLostError(id);
      await fsp.unlink(target);
      await verify();
      handle = await fsp.open(target, "wx", 0o600);
    }
    let owned: fs.BigIntStats;
    try {
      await handle.writeFile(claimText, "utf8");
      await handle.sync();
      owned = await handle.stat({ bigint: true });
    } finally { await handle.close(); }
    await verify();
    if (owned.nlink !== 1n || !sameRegularFileSnapshot(owned, await fsp.lstat(target, { bigint: true }))) throw new GoalOwnershipLostError(id);
    const stillOwned = async (): Promise<fs.BigIntStats | null> => {
      const current = await fsp.lstat(target, { bigint: true }).catch((error: NodeJS.ErrnoException) => {
        if (error.code === "ENOENT") return null; throw error;
      });
      if (!current || !sameRegularFileSnapshot(owned, current)) return null;
      return current;
    };
    return Object.assign(async () => {
      // Only the owner removes its claim; a replaced claim belongs to the execution that now holds it.
      await withStateRecordLock(`${target}.admission`, async verifyRelease => {
        await verifyRelease();
        if (await stillOwned()) await fsp.unlink(target);
      });
    }, { assertOwned: async () => {
      if (!(await stillOwned())) throw new GoalOwnershipLostError(id);
    } });
  }

  async schedulerOwnerAlive(id: string): Promise<boolean> {
    const target = this.schedulerLockPath(id);
    try {
      const owner = this.lockOwner(await readStateJson(target, 16_384));
      if (!Number.isInteger(owner.pid) || owner.pid! <= 0 || !owner.startKey ||
          !Number.isFinite(Date.parse(owner.at ?? ""))) return true;
      return this.ownerIsLive(owner, { at: 0 }, Date.now());
    } catch (error) {
      // Missing is distinct from unreadable or otherwise unverified.
      return (error as NodeJS.ErrnoException).code !== "ENOENT";
    }
  }

  private async prune(): Promise<void> {
    let names:string[]=[]; try { names=await fsp.readdir(this.recordsDir()); } catch { return; }
    names=names.filter((value)=>value.endsWith(".json"));
    if(names.length<=this.maxGoals) return;
    const records:GoalRecord[]=[];
    for(const name of names){
      try { records.push(await this.require(name.slice(0, -5))); } catch {}
    }
    records.sort((a,b)=>b.updatedAt.localeCompare(a.updatedAt));
    let retained=0;
    for(const record of records){
      // Pending and in-flight Goals are never evidence to evict; only finished records are.
      const protectedState=["running","paused","awaiting_review","awaiting_projection","proposed","approved"].includes(record.state);
      if(protectedState||retained<this.maxGoals){retained+=1;continue;}
      await fsp.rm(this.recordPath(record.id),{force:true}).catch(()=>undefined);
      await fsp.rm(this.runtimePath(record.id),{force:true}).catch(()=>undefined);
    }
  }
}
