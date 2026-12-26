import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import { captureWorkspaceRootIdentity, assertWorkspaceRootIdentity, sameRegularFileSnapshot } from "./guard.js";

// A legitimate concurrent writer publishes records with temp+rename, so a
// pathname can re-resolve to a complete new version while a bounded read is in
// flight. Those conflicts are transient: every attempt observes one consistent
// old or new version, so readBoundedRegularFile retries the whole
// lstat -> open -> stat -> read -> re-stat sequence from scratch (bounded
// attempts with a short backoff) instead of failing a harmless read. Genuine
// tamper evidence never retries: content that shrinks mid-read, invalid file
// shapes, permission anomalies and other unexpected errors stay fail-closed.
// The marker is honored only inside this module's read path; direct
// readBoundedHandle callers keep today's fail-closed behavior.
type TransientReadConflict = Error & { transientReadConflict?: true };

function transientReadConflict(message: string): TransientReadConflict {
  const error: TransientReadConflict = new Error(message);
  error.transientReadConflict = true;
  return error;
}

function isTransientReadConflict(error: unknown): boolean {
  return error instanceof Error && (error as TransientReadConflict).transientReadConflict === true;
}

const BOUNDED_READ_ATTEMPTS = 5;
const BOUNDED_READ_RETRY_DELAY_MS = 25;

// State records are bounded on read as well as write. Bind the read to a
// regular file snapshot, not a potentially substituted pathname.
export async function readBoundedHandle(handle: fsp.FileHandle, snapshot: fs.BigIntStats, maxBytes: number): Promise<Buffer> {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0 || !snapshot.isFile() || snapshot.size > BigInt(maxBytes)) {
    throw new Error("Invalid or oversized regular file.");
  }
  if (!sameRegularFileSnapshot(snapshot, await handle.stat({ bigint: true }))) throw transientReadConflict("File changed during opening.");
  const buffer = Buffer.alloc(Number(snapshot.size) + 1);
  let total = 0;
  while (total < buffer.length) {
    const part = await handle.read(buffer, total, buffer.length - total, total);
    if (!part.bytesRead) break;
    total += part.bytesRead;
  }
  if (BigInt(total) !== snapshot.size) throw new Error("File shrank during bounded reading.");
  if (!sameRegularFileSnapshot(snapshot, await handle.stat({ bigint: true }))) throw transientReadConflict("File changed during bounded reading.");
  return buffer.subarray(0, total);
}

export async function readBoundedRegularFile(file: string, maxBytes: number): Promise<{ bytes: Buffer; stat: fs.BigIntStats }> {
  for (let attempt = 1; ; attempt += 1) {
    try {
      // Only an initial missing pathname may be interpreted as absence. After a
      // prior observation inside this read, a vanishing name is a concurrent
      // change, so it stays in the transient class and, if it persists, surfaces
      // as the documented disappearance after the retry budget is spent.
      let before: fs.BigIntStats;
      try {
        before = await fsp.lstat(file, { bigint: true });
      } catch (error) {
        if (attempt > 1 && (error as NodeJS.ErrnoException).code === "ENOENT") throw transientReadConflict("File disappeared during bounded reading.");
        throw error;
      }
      if (!before.isFile() || before.isSymbolicLink() || before.ino === 0n ||
          !Number.isSafeInteger(maxBytes) || maxBytes < 0 || before.size > BigInt(maxBytes)) {
        throw new Error("Invalid or oversized regular file.");
      }
      try {
        const handle = await fsp.open(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
        try {
          const bytes = await readBoundedHandle(handle, before, maxBytes);
          if (!sameRegularFileSnapshot(before, await fsp.lstat(file, { bigint: true }))) {
            throw transientReadConflict("File changed during bounded reading.");
          }
          return { bytes, stat: before };
        } finally { await handle.close(); }
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") throw transientReadConflict("File disappeared during bounded reading.");
        throw error;
      }
    } catch (error) {
      if (attempt >= BOUNDED_READ_ATTEMPTS || !isTransientReadConflict(error)) throw error;
      await delay(BOUNDED_READ_RETRY_DELAY_MS * attempt);
    }
  }
}

export async function readStateJson(file: string, maxBytes: number): Promise<unknown> {
  const { bytes } = await readBoundedRegularFile(file, maxBytes);
  return JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
}

export function assertStateRecordKey(record: unknown, id: string, workspaceId?: string): void {
  if (!record || typeof record !== "object" || Array.isArray(record)) throw new Error("Malformed state record.");
  const value = record as Record<string, unknown>;
  if (value.schemaVersion !== 1 || value.id !== id || (workspaceId !== undefined && value.workspaceId !== workspaceId)) {
    throw new Error("State record identity does not match its storage key.");
  }
}

// Only a valid, stable record naming a provably dead PID is recoverable: a
// fresh empty lock can inherit an old NTFS creation time, a live writer can
// be suspended before publishing its PID, and a reused PID that answers the
// liveness probe is treated as live — age never proves death, and a live or
// substituted claim is never stolen.
async function deadLockHolder(target: string): Promise<number | null> {
  let stat: fs.Stats;
  try { stat = await fsp.lstat(target); } catch { return null; }
  if (!stat.isFile() || stat.size === 0 || stat.size > 4096) return null;
  let raw: unknown;
  try {
    const { bytes } = await readBoundedRegularFile(target, 4096);
    raw = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
  } catch (error) {
    if (isTransientReadConflict(error)) return null;
    return null;
  }
  const holder = (raw !== null && typeof raw === "object" ? (raw as { pid?: unknown }).pid : undefined);
  if (typeof holder !== "number" || !Number.isSafeInteger(holder) || holder <= 0) return null;
  // Our own PID on the record is NOT proof of deadlock: a concurrent
  // transaction inside this same process legitimately holds the lock while
  // its holder is mid-task. Treat it as live and let the acquire deadline
  // produce the honest busy error instead of failing a healthy waiter.
  if (holder === process.pid) return null;
  try { process.kill(holder, 0); return null; }
  catch (error) { return (error as NodeJS.ErrnoException).code === "ESRCH" ? holder : null; }
}

// Serialize cooperating reapers through a `.recover` claim so a second
// contender cannot unlink a replacement lock after the first removes the dead
// owner's record; an ambiguous claim stays for reviewed recovery.
async function recoverAbandonedLock(target: string): Promise<void> {
  const dead = await deadLockHolder(target);
  if (dead === null) return;
  const claim = `${target}.recover`;
  let owned: fs.BigIntStats | undefined;
  const handle = await fsp.open(claim, "wx", 0o600).catch(() => null);
  if (!handle) return;
  try {
    await handle.writeFile(JSON.stringify({ pid: process.pid, createdAt: new Date().toISOString() }));
    await handle.sync();
    owned = await handle.stat({ bigint: true });
  } finally { await handle.close(); }
  try {
    if (await deadLockHolder(target) !== dead) return;
    // A transient Windows holder (AV, indexer) on the DEAD owner's file must
    // not abort the acquire with a raw errno: fall back to the wait loop,
    // which still surfaces the honest busy error at its deadline.
    try { await fsp.unlink(target); } catch { return; }
  } finally {
    if (owned !== undefined) {
      try {
        const current = await fsp.lstat(claim, { bigint: true });
        if (owned.nlink === 1n && sameRegularFileSnapshot(owned, current)) await fsp.unlink(claim);
      } catch { /* an unreleasable claim stays for reviewed recovery */ }
    }
  }
}

// Cooperating processes share a short metadata transaction, never the actual
// operation execution. An abandoned or substituted claim is not stolen — with
// the settings store's one provable exception: a stable record naming a PID
// the OS reports as dead (ESRCH) is recovered behind a serialized claim.
export async function withStateRecordLock<T>(
  target: string,
  task: (assertOwned: () => Promise<void>) => Promise<T>
): Promise<T> {
  const parent = path.dirname(target);
  await fsp.mkdir(parent, { recursive: true, mode: 0o700 });
  const directory = { root: parent };
  const directoryIdentity = captureWorkspaceRootIdentity(directory);
  const deadline = Date.now() + 5000;
  let handle: Awaited<ReturnType<typeof fsp.open>>;
  let recoveryAttempted = false;
  for (;;) {
    assertWorkspaceRootIdentity(directory, directoryIdentity);
    try { handle = await fsp.open(target, "wx", 0o600); break; }
    catch (error) {
      const code = (error as NodeJS.ErrnoException).code ?? "";
      if (code !== "EEXIST" && !(process.platform === "win32" && ["EPERM", "EACCES", "EBUSY"].includes(code))) throw error;
      if (!recoveryAttempted) {
        recoveryAttempted = true;
        await recoverAbandonedLock(target);
        continue;
      }
      if (Date.now() >= deadline) throw new Error("State record transaction is busy or abandoned; reconcile the lock owner before retrying.");
      await delay(25);
    }
  }
  let owned: fs.BigIntStats | undefined;
  try {
    await handle.writeFile(JSON.stringify({ pid: process.pid, createdAt: new Date().toISOString() }));
    await handle.sync();
    owned = await handle.stat({ bigint: true });
  } finally { await handle.close(); }
  const assertOwned = async () => {
    assertWorkspaceRootIdentity(directory, directoryIdentity);
    const current = await fsp.lstat(target, { bigint: true });
    if (!owned || owned.nlink !== 1n || !sameRegularFileSnapshot(owned, current)) {
      throw new Error("State record lock ownership changed; retained for reviewed recovery.");
    }
  };
  try {
    await assertOwned();
    const result = await task(assertOwned);
    await assertOwned();
    await fsp.unlink(target);
    return result;
  } catch (error) {
    // The failure that happened first stays primary. A claim that was lost or cannot be
    // released afterwards is attached to it and left for reviewed recovery, never substituted.
    await assertOwned().then(() => fsp.unlink(target)).catch((cleanupError: unknown) => attachCleanupError(error, cleanupError));
    throw error;
  }
}

function attachCleanupError(primary: unknown, cleanupError: unknown): void {
  if (!(primary instanceof Error) || primary === cleanupError || primary.message === (cleanupError as Error | undefined)?.message) return;
  const carrier = primary as Error & { cause?: unknown };
  if (carrier.cause === undefined) carrier.cause = cleanupError;
}

export async function writeStateJsonAtomic(target: string, value: unknown, maxBytes: number, assertOwned: () => Promise<void>): Promise<void> {
  const json = JSON.stringify(value) + "\n";
  if (Buffer.byteLength(json, "utf8") > maxBytes) throw new Error("State record exceeded bounded storage limit.");
  await assertOwned();
  const before = await fsp.lstat(target, { bigint: true }).catch(error => {
    if (error.code === "ENOENT") return null;
    throw error;
  });
  if (before && (!before.isFile() || before.nlink !== 1n || before.ino === 0n)) throw new Error("Invalid state record destination.");
  const temp = target + "." + process.pid + "." + randomBytes(6).toString("hex") + ".tmp";
  const handle = await fsp.open(temp, "wx", 0o600);
  let owned: fs.BigIntStats | undefined;
  try {
    try {
      await handle.writeFile(json, "utf8");
      await handle.sync();
      owned = await handle.stat({ bigint: true });
    } finally { await handle.close(); }
    const deadline = Date.now() + 5000;
    for (;;) {
      await assertOwned();
      if (!sameRegularFileSnapshot(owned, await fsp.lstat(temp, { bigint: true }))) throw new Error("State record temporary file identity changed.");
      const current = await fsp.lstat(target, { bigint: true }).catch(error => {
        if (error.code === "ENOENT") return null;
        throw error;
      });
      if (before ? !current || !sameRegularFileSnapshot(before, current) : current !== null) {
        throw new Error("State record destination changed; reconcile before retrying.");
      }
      // Re-attest after the final destination observation, not before its await.
      await assertOwned();
      try { await fsp.rename(temp, target); break; }
      catch (error) {
        if (process.platform !== "win32" || !["EPERM", "EACCES", "EBUSY"].includes((error as NodeJS.ErrnoException).code ?? "") || Date.now() >= deadline) throw error;
        await delay(100);
      }
    }
  } catch (error) {
    try {
      await assertOwned();
      if (owned && sameRegularFileSnapshot(owned, await fsp.lstat(temp, { bigint: true }))) await fsp.unlink(temp);
    } catch (cleanupError) { attachCleanupError(error, cleanupError); }
    throw error;
  }
}
