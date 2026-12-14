import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { randomBytes } from "node:crypto";
import type { GoalRecord } from "./types.js";
import type { CodexProConfig } from "../config.js";
import { validateAbsoluteWorkspaceRoot, sameRegularFileSnapshot } from "../guard.js";
import { processStartIdentity } from "../processIdentity.js";
import { readStateJson, assertStateRecordKey } from "../stateRecord.js";

const MAX_GOAL_BYTES = 256 * 1024;
function safeId(value: string): string {
  if (typeof value !== "string" || !/^goal_[A-Za-z0-9-]{1,80}$/.test(value)) throw new Error("Invalid goal id.");
  return value;
}
function pidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; } catch (error) { return (error as NodeJS.ErrnoException).code === "EPERM"; }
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
    return this.withRecordLock(id, async () => {
      // A running scheduler writes only while its claim is current, so a replaced execution
      // never overwrites the state of the one that superseded it.
      if (assertOwnership) await assertOwnership();
      const current = await this.require(id);
      const next = await mutate(structuredClone(current));
      if (assertOwnership) await assertOwnership();
      assertStateRecordKey(next, current.id, current.workspaceId);
      if (next.workspaceRoot !== current.workspaceRoot || next.workspaceRootIdentity !== current.workspaceRootIdentity) throw new Error("Goal workspace identity cannot change during update.");
      next.updatedAt = new Date().toISOString();
      return this.save(next);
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
  private async readLockOwner(file: string): Promise<GoalLockOwner> {
    try { return this.lockOwner(JSON.parse(await fsp.readFile(file, "utf8"))); } catch { return {}; }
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

  private async withRecordLock<T>(id: string, task: () => Promise<T>): Promise<T> {
    await this.ensureDirs(); const lockDir = this.editLockDir(id); const deadline = Date.now() + this.lockTimeoutMs;
    const startKey = this.ownStartKey(); const probed = { at: 0 };
    for (;;) {
      try { await fsp.mkdir(lockDir, { mode: 0o700 }); break; }
      catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
        const now = Date.now();
        if (!this.ownerIsLive(await this.readLockOwner(path.join(lockDir, "owner.json")), probed, now)) {
          await fsp.rm(lockDir, { recursive: true, force: true }).catch(() => undefined); continue;
        }
        if (now >= deadline) throw new Error(`Goal record lock is busy: ${id}`);
        await delay(25);
      }
    }
    try {
      await fsp.writeFile(path.join(lockDir, "owner.json"), JSON.stringify({ pid: process.pid, at: new Date().toISOString(), ...(startKey ? { startKey } : {}) }), { mode: 0o600 });
    } catch (error) { await fsp.rm(lockDir, { recursive: true, force: true }).catch(() => undefined); throw error; }
    try { return await task(); } finally { await this.releaseRecordLock(lockDir); }
  }
  private async releaseRecordLock(lockDir: string): Promise<void> {
    // Only the recorded owner removes its claim; a replaced claim belongs to its new owner.
    const owner = await this.readLockOwner(path.join(lockDir, "owner.json"));
    if (owner.pid !== process.pid || (owner.startKey ?? null) !== (this.selfStartKey ?? null)) return;
    await fsp.rm(lockDir, { recursive: true, force: true }).catch(() => undefined);
  }

  async acquireScheduler(id: string): Promise<GoalSchedulerClaim> {
    await this.ensureDirs(); const target = this.schedulerLockPath(id);
    const startKey = this.ownStartKey();
    const claimText = `${JSON.stringify({ pid: process.pid, at: new Date().toISOString(), ...(startKey ? { startKey } : {}) })}\n`;
    for (;;) {
      let handle: Awaited<ReturnType<typeof fsp.open>>;
      try { handle = await fsp.open(target, "wx", 0o600); }
      catch (error) {
        const code = (error as NodeJS.ErrnoException).code ?? "";
        if (code !== "EEXIST" && !(process.platform === "win32" && WINDOWS_RENAME_RETRY_CODES.has(code))) throw error;
        const content = await fsp.readFile(target, "utf8").then((text) => text, () => "");
        const now = Date.now();
        let owner: GoalLockOwner | undefined;
        try { owner = this.lockOwner(JSON.parse(content)); } catch { owner = undefined; }
        // A claim whose owner cannot be read is either still being written or abandoned;
        // only its age tells those apart, so a fresh one is never stolen.
        const live = owner === undefined || typeof owner.pid !== "number"
          ? await fsp.stat(target).then((stat) => now - stat.mtimeMs < LOCK_IDENTITY_GRACE_MS, () => true)
          : this.ownerIsLive(owner, { at: 0 }, now);
        if (live) throw new Error(`Goal scheduler already has a live owner: ${id}`);
        await fsp.rm(target, { force: true });
        continue;
      }
      try { await handle.writeFile(claimText, "utf8"); await handle.sync(); } finally { await handle.close(); }
      break;
    }
    const owned = await fsp.lstat(target, { bigint: true });
    const stillOwned = async (): Promise<fs.BigIntStats | null> => {
      const current = await fsp.lstat(target, { bigint: true }).catch((error: NodeJS.ErrnoException) => {
        if (error.code === "ENOENT") return null; throw error;
      });
      if (!current || !sameRegularFileSnapshot(owned, current)) return null;
      return current;
    };
    return Object.assign(async () => {
      // Only the owner removes its claim; a replaced claim belongs to the execution that now holds it.
      if (await stillOwned().catch(() => null)) await fsp.unlink(target);
    }, { assertOwned: async () => {
      if (!(await stillOwned())) throw new GoalOwnershipLostError(id);
    } });
  }

  async schedulerOwnerAlive(id: string): Promise<boolean> {
    const owner = await this.readLockOwner(this.schedulerLockPath(id));
    if (typeof owner.pid !== "number") return false;
    return this.ownerIsLive(owner, { at: 0 }, Date.now());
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
