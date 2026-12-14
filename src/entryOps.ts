import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import type { CodexProConfig } from "./config.js";
import { CodexProError, displayPath, isSubpath } from "./guard.js";
import type { PathGuard, Workspace } from "./guard.js";
import { withFileWriteLocks } from "./fsOps.js";
import { assertCompletedReplay, type OperationManager } from "./operations/manager.js";

const DIRECTORY_COUNT_CAP = 1000;
const MOVE_SCAN_ENTRY_CAP = 4096;
const MOVE_SCAN_TIME_MS = 2000;

export interface EntryInfo {
  path: string;
  type: "file" | "directory" | "symlink" | "other";
  sizeBytes: number | null;
  createdAt: string | null;
  modifiedAt: string | null;
  mode: string | null;
  links: number | null;
  entries: number | null;
  entriesTruncated?: boolean;
}

export interface MoveEntryRequest {
  source: string;
  destination: string;
  idempotencyKey?: string;
  /** Optional tighter scan bound for limited callers; never raises the 4096-entry safety cap. */
  maxScanEntries?: number;
  /** Optional tighter scan bound for limited callers; never raises the 2 second safety cap. */
  maxScanMs?: number;
  /**
   * Governing workspace for the destination when it belongs to a different
   * authorized scope than the source (Unrestricted cross-workspace moves).
   * The destination is fully validated against this workspace's own guard,
   * policy and protected-path rules.
   */
  destinationWorkspace?: Workspace;
}

function errnoCode(error: unknown): string {
  const code = (error as NodeJS.ErrnoException | null)?.code;
  return typeof code === "string" ? code : "";
}

function sameResolvedPath(left: string, right: string): boolean {
  return process.platform === "win32" ? left.toLowerCase() === right.toLowerCase() : left === right;
}

function boundedCap(value: number | undefined, cap: number): number {
  if (value === undefined || !Number.isFinite(value)) return cap;
  return Math.max(1, Math.min(cap, Math.floor(value)));
}

async function lstatOrNull(absPath: string): Promise<fs.Stats | null> {
  try {
    return await fsp.lstat(absPath);
  } catch (error) {
    if (errnoCode(error) === "ENOENT") return null;
    throw error;
  }
}

function isoTime(value: Date): string | null {
  return value.getTime() > 0 ? value.toISOString() : null;
}

// Read-only metadata for one workspace entry. All scope decisions come from
// PathGuard.resolve (read mode); file content is never read and links are not followed.
export async function inspectEntry(config: CodexProConfig, guard: PathGuard, workspace: Workspace, targetPath: string, options: { entryCap?: number } = {}): Promise<EntryInfo> {
  const target = guard.resolve(workspace, targetPath);
  const info = await lstatOrNull(target.absPath);
  if (!info) throw new CodexProError(`Path does not exist: ${target.relPath}`);
  const type = info.isSymbolicLink() ? "symlink" : info.isFile() ? "file" : info.isDirectory() ? "directory" : "other";
  let entries: number | null = null;
  let entriesTruncated: boolean | undefined;
  if (info.isDirectory()) {
    const cap = boundedCap(options.entryCap, DIRECTORY_COUNT_CAP);
    entries = 0;
    entriesTruncated = false;
    let handle: fs.Dir;
    try {
      handle = await fsp.opendir(target.absPath);
    } catch (error) {
      throw new CodexProError(`Unable to read directory entries (${errnoCode(error) || "unknown error"}): ${target.relPath}`);
    }
    try {
      for (;;) {
        const entry = await handle.read();
        if (!entry) break;
        entries += 1;
        if (entries > cap) {
          entries = cap;
          entriesTruncated = true;
          break;
        }
      }
    } finally {
      await handle.close();
    }
  }
  return {
    path: target.relPath,
    type,
    sizeBytes: info.size,
    createdAt: isoTime(info.birthtime),
    modifiedAt: isoTime(info.mtime),
    mode: `0o${(info.mode & 0o777).toString(8)}`,
    links: info.nlink,
    entries,
    ...(entriesTruncated !== undefined ? { entriesTruncated } : {})
  };
}

// Idempotent guarded mkdir -p: only the missing components below the deepest
// existing ancestor are created, one at a time without `recursive`, and every
// component is re-validated through the guard immediately before its mkdir.
// A reused idempotency key replays the existing receipt without repeating the
// mutation — the same semantics as OperationManager.execute — so the key
// lookup runs before any filesystem state check. Only a completed receipt
// replays as the ordinary success shape: a failed receipt is refused with its
// recorded error and an unfinished (started) receipt fails closed for
// reconciliation (assertCompletedReplay), and neither repeats the mutation.
export async function createDirectory(config: CodexProConfig, guard: PathGuard, operationManager: OperationManager, workspace: Workspace, dirPath: string, options: { idempotencyKey?: string } = {}): Promise<{ path: string; created: string[]; operationId: string; replayed?: boolean }> {
  const target = guard.resolve(workspace, dirPath, { forWrite: true });
  const receipt = await operationManager.start({ kind: "create_directory", idempotencyKey: options.idempotencyKey, intent: { path: target.relPath } });
  if (receipt.reused) {
    assertCompletedReplay(receipt);
    return { path: target.relPath, created: [], operationId: receipt.id, replayed: true };
  }
  const created: string[] = [];
  try {
    const existing = await lstatOrNull(target.absPath);
    if (existing) {
      if (existing.isSymbolicLink() || !existing.isDirectory()) {
        throw new CodexProError(`Entry already exists and is not a directory: ${target.relPath}`);
      }
      await operationManager.complete(receipt.id, { paths: [], items: 0 });
      return { path: target.relPath, created: [], operationId: receipt.id };
    }
    const missing: string[] = [];
    let probe = target.absPath;
    for (;;) {
      missing.unshift(probe);
      const parent = path.dirname(probe);
      if (parent === probe) break;
      const parentInfo = await lstatOrNull(parent);
      if (!parentInfo) {
        probe = parent;
        continue;
      }
      if (parentInfo.isSymbolicLink() || !parentInfo.isDirectory()) {
        throw new CodexProError(`Existing parent is not a directory: ${displayPath(parent, workspace.root)}`);
      }
      break;
    }
    for (const next of missing) {
      const checked = guard.resolve(workspace, next, { forWrite: true });
      try {
        await fsp.mkdir(checked.absPath);
      } catch (error) {
        if (errnoCode(error) !== "EEXIST") {
          throw new CodexProError(`Unable to create directory (${errnoCode(error) || "unknown error"}): ${checked.relPath}`);
        }
        const raced = await lstatOrNull(checked.absPath);
        if (!raced || raced.isSymbolicLink() || !raced.isDirectory()) {
          throw new CodexProError(`Another process created a non-directory entry at ${checked.relPath} during creation; reconcile before retrying.`);
        }
      }
      created.push(checked.relPath);
    }
    await operationManager.complete(receipt.id, { paths: created, items: created.length });
    return { path: target.relPath, created, operationId: receipt.id };
  } catch (error) {
    try { await operationManager.fail(receipt.id, error, created.length ? { paths: created, items: created.length } : undefined); } catch {}
    throw error;
  }
}

// Non-symlink descendants must all pass guard.resolve before a directory move.
// Symlink descendants are skipped: the link itself moves and is never followed.
async function assertDescendantsMovable(guard: PathGuard, workspace: Workspace, sourceAbs: string, sourceRel: string, bounds: { maxScanEntries?: number; maxScanMs?: number }): Promise<void> {
  const entryCap = boundedCap(bounds.maxScanEntries, MOVE_SCAN_ENTRY_CAP);
  const deadline = Date.now() + boundedCap(bounds.maxScanMs, MOVE_SCAN_TIME_MS);
  let visited = 0;
  const walk = async (dirAbs: string, dirRel: string): Promise<void> => {
    let handle: fs.Dir;
    try {
      handle = await fsp.opendir(dirAbs);
    } catch (error) {
      throw new CodexProError(`Unable to scan directory for move (${errnoCode(error) || "unknown error"}): ${dirRel || sourceRel}`);
    }
    try {
      for (;;) {
        if (visited > entryCap || Date.now() > deadline) {
          throw new CodexProError(`Directory too large to verify; move individual entries instead: ${sourceRel}`);
        }
        const entry = await handle.read();
        if (!entry) return;
        visited += 1;
        if (entry.isSymbolicLink()) continue;
        const childAbs = path.join(dirAbs, entry.name);
        const childRel = dirRel ? `${dirRel}/${entry.name}` : entry.name;
        try {
          guard.resolve(workspace, childAbs);
        } catch (error) {
          const detail = error instanceof Error ? error.message : String(error);
          throw new CodexProError(`Refusing to move: blocked or protected descendant "${childRel}" (${detail})`);
        }
        if (entry.isDirectory()) await walk(childAbs, childRel);
      }
    } finally {
      await handle.close();
    }
  };
  await walk(sourceAbs, "");
}

// Rename-only move that never overwrites and never crosses volumes. Both paths
// are guard-resolved for write, the source is identity-checked before and the
// destination after the rename, and the whole mutation runs under file write locks.
// A reused idempotency key replays the existing receipt without repeating the
// mutation — a completed move consumed the source name, so the replay lookup
// runs before any filesystem state check (the same semantics as
// OperationManager.execute). Refusals after the receipt is opened record the
// failure like execute() does for refused tasks. Only a completed receipt
// replays as the ordinary success shape: a failed receipt is refused with its
// recorded error and an unfinished (started) receipt — including an
// applied-but-unverified move awaiting reconciliation — fails closed without
// performing the mutation (assertCompletedReplay).
export async function moveEntry(config: CodexProConfig, guard: PathGuard, operationManager: OperationManager, workspace: Workspace, request: MoveEntryRequest): Promise<{ source: string; destination: string; operationId: string; replayed?: boolean }> {
  const destinationWorkspace = request.destinationWorkspace ?? workspace;
  const source = guard.resolve(workspace, request.source, { forWrite: true });
  const destination = guard.resolve(destinationWorkspace, request.destination, { forWrite: true });
  if (sameResolvedPath(source.absPath, destination.absPath)) {
    throw new CodexProError(`Source and destination are the same path: ${source.relPath}`);
  }
  if (sameResolvedPath(source.absPath, workspace.root)) {
    throw new CodexProError("Moving the workspace root is refused; move individual entries instead.");
  }
  if (isSubpath(destination.absPath, source.absPath)) {
    throw new CodexProError(`Destination is inside the source; moving an entry into its own subtree is refused: ${destination.relPath}`);
  }
  if (!sameResolvedPath(path.parse(source.absPath).root, path.parse(destination.absPath).root)) {
    throw new CodexProError(`Cross-volume moves are not supported; copy through a guarded write instead: ${source.relPath} -> ${destination.relPath}`);
  }

  const receipt = await operationManager.start({ kind: "move_entry", idempotencyKey: request.idempotencyKey, intent: { source: source.relPath, destination: destination.relPath } });
  if (receipt.reused) {
    assertCompletedReplay(receipt);
    return { source: source.relPath, destination: destination.relPath, operationId: receipt.id, replayed: true };
  }
  let applied = false;
  try {
    const sourceInfo = await lstatOrNull(source.absPath);
    if (!sourceInfo) throw new CodexProError(`Source does not exist: ${source.relPath}`);
    if (sourceInfo.isSymbolicLink() || !(sourceInfo.isFile() || sourceInfo.isDirectory())) {
      throw new CodexProError(`Source must be a regular file or a directory; symlinks and other entry types are refused: ${source.relPath}`);
    }
    if (await lstatOrNull(destination.absPath)) {
      throw new CodexProError(`Destination already exists; move never overwrites: ${destination.relPath}`);
    }
    const destinationParent = await lstatOrNull(path.dirname(destination.absPath));
    if (!destinationParent || destinationParent.isSymbolicLink() || !destinationParent.isDirectory()) {
      throw new CodexProError(`Destination parent directory does not exist or is not a directory: ${displayPath(path.dirname(destination.absPath), workspace.root)}`);
    }
    const snapshot = await fsp.lstat(source.absPath, { bigint: true });
    if (snapshot.ino === 0n) throw new CodexProError(`Source filesystem identity is unavailable: ${source.relPath}`);
    if (sourceInfo.isDirectory()) await assertDescendantsMovable(guard, workspace, source.absPath, source.relPath, request);

    const result = await withFileWriteLocks([source.absPath, destination.absPath], async () => {
      const lockedSource = guard.resolve(workspace, request.source, { forWrite: true });
      const lockedDestination = guard.resolve(destinationWorkspace, request.destination, { forWrite: true });
      if (!sameResolvedPath(lockedSource.absPath, source.absPath) || !sameResolvedPath(lockedDestination.absPath, destination.absPath)) {
        throw new CodexProError(`Move paths changed during preparation; reconcile and retry: ${source.relPath} -> ${destination.relPath}`);
      }
      const current = await fsp.lstat(lockedSource.absPath, { bigint: true });
      if (current.ino === 0n || current.dev !== snapshot.dev || current.ino !== snapshot.ino || current.birthtimeNs !== snapshot.birthtimeNs || current.nlink !== snapshot.nlink) {
        throw new CodexProError(`Source changed during move preparation; refusing to move: ${source.relPath}`);
      }
      if (await lstatOrNull(lockedDestination.absPath)) {
        throw new CodexProError(`Destination already exists; move never overwrites: ${destination.relPath}`);
      }
      // A file move publishes through an exclusive hard link, mirroring the
      // guarded write path: rename would silently replace a destination that a
      // non-cooperating process created after the absence check, while link
      // fails closed on any existing entry. A directory move keeps rename
      // (Windows refuses an existing destination; POSIX only replaces an empty
      // directory) — that residual window is documented.
      if (sourceInfo.isFile()) {
        try {
          await fsp.link(lockedSource.absPath, lockedDestination.absPath);
        } catch (error) {
          if (errnoCode(error) === "EEXIST") {
            throw new CodexProError(`Destination appeared during the move; move never overwrites: ${destination.relPath}`);
          }
          if (["EPERM", "ENOSYS", "EOPNOTSUPP", "ENOTSUP"].includes(errnoCode(error))) {
            // Fail closed: this filesystem cannot publish an entry
            // exclusively, and the only alternative (rename) would silently
            // replace a destination created by a non-cooperating process
            // inside the check -> rename window. The move is refused without
            // touching either path; a guarded write of the content followed
            // by a guarded delete of the source performs the same move
            // safely.
            throw new CodexProError(`This filesystem does not support exclusive hard-link publication, so the move cannot be performed safely here (a rename fallback would overwrite a destination created concurrently); copy with a guarded write and remove the source with a guarded delete instead: ${source.relPath} -> ${destination.relPath}`);
          }
          throw new CodexProError(`Move failed (${errnoCode(error) || "unknown error"}): ${source.relPath} -> ${destination.relPath}`);
        }
        // The publication link put the moved inode at the destination; the
        // move is applied from this point on. unlink removes whatever the
        // source PATH currently holds, so verify the path still holds the
        // moved inode immediately before unlinking: if a non-cooperating
        // process replaced the source path after the in-lock identity check,
        // the replacement — not our inode — sits there, and unlinking it
        // would destroy content we did not move. The gap between this lstat
        // and the unlink cannot be closed in userspace (no identity-checked
        // unlink); it reduces the vulnerable window from "everything since
        // the in-lock check, including the link" to two adjacent syscalls.
        applied = true;
        const preUnlink = await fsp.lstat(lockedSource.absPath, { bigint: true }).catch((error: unknown) => {
          if (errnoCode(error) === "ENOENT") return null;
          throw error;
        });
        if (preUnlink && (preUnlink.dev !== snapshot.dev || preUnlink.ino !== snapshot.ino || preUnlink.birthtimeNs !== snapshot.birthtimeNs)) {
          throw new CodexProError(`Move published the destination, but the source path was replaced by different content before it could be removed; the replacement was left untouched and the destination holds the moved content. Reconcile both paths: ${source.relPath} -> ${destination.relPath}`);
        }
        try {
          await fsp.unlink(lockedSource.absPath);
        } catch (error) {
          if (errnoCode(error) !== "ENOENT") {
            throw new CodexProError(`Move published the destination, but the source name could not be removed (${errnoCode(error) || "unknown error"}); reconcile the duplicate: ${source.relPath} -> ${destination.relPath}`);
          }
          // The only way to reach this ENOENT is the source name vanishing
          // between the identity-verified lstat above and the unlink (a
          // concurrent removal). Nothing was destroyed and the destination
          // holds the moved content — the move is complete.
        }
      } else {
        try {
          await fsp.rename(lockedSource.absPath, lockedDestination.absPath);
          applied = true;
        } catch (error) {
          if (errnoCode(error) === "EXDEV") {
            throw new CodexProError(`Cross-volume moves are not supported; copy through a guarded write instead: ${source.relPath} -> ${destination.relPath}`);
          }
          throw new CodexProError(`Move failed (${errnoCode(error) || "unknown error"}): ${source.relPath} -> ${destination.relPath}`);
        }
      }
      const moved = await fsp.lstat(lockedDestination.absPath, { bigint: true }).catch(() => null);
      const sourceStillPresent = await lstatOrNull(lockedSource.absPath);
      if (!moved || moved.ino === 0n || moved.dev !== snapshot.dev || moved.ino !== snapshot.ino || moved.birthtimeNs !== snapshot.birthtimeNs) {
        throw new CodexProError(`Move was applied but could not be verified; reconcile the actual state before retrying: ${source.relPath} -> ${destination.relPath}`);
      }
      // The recorded link count must survive the link+unlink round trip (and a
      // rename changes nothing): a mismatch means a concurrent alias appeared
      // on — or disappeared from — the moved inode, and this receipt must not
      // certify the move until that change is reconciled.
      if (moved.nlink !== snapshot.nlink) {
        throw new CodexProError(`Move was applied, but the moved entry's link count (${moved.nlink}) no longer matches the recorded snapshot (${snapshot.nlink}); reconcile the concurrent hardlink change before retrying: ${source.relPath} -> ${destination.relPath}`);
      }
      if (sourceStillPresent) {
        throw new CodexProError(`Move was applied, but the source path holds content again; reconcile the actual state before retrying: ${source.relPath} -> ${destination.relPath}`);
      }
      await operationManager.complete(receipt.id, { paths: [source.relPath, destination.relPath], items: 1 });
      return { source: source.relPath, destination: destination.relPath, operationId: receipt.id };
    });
    return result;
  } catch (error) {
    // Like the shared execute() path: an applied-but-unverified mutation stays
    // "started" for reconciliation instead of being reported as failed.
    if (!applied) {
      try { await operationManager.fail(receipt.id, error); } catch {}
    }
    throw error;
  }
}
