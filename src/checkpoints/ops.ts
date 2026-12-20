import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { createHash, randomUUID } from "node:crypto";
import type { CodexProConfig } from "../config.js";
import { CodexProError, captureWorkspaceRootIdentity, assertWorkspaceRootIdentity, displayPath, isSubpath, normalizeRelPath, sameRegularFileSnapshot, type PathGuard, type Workspace } from "../guard.js";
import { canonicalWriteKey, withFileWriteLocks, writeGuardedFile } from "../fsOps.js";
import { readBoundedRegularFile } from "../stateRecord.js";
import { OperationReceiptUnconfirmedError, type OperationManager } from "../operations/manager.js";
import type { OperationReceipt } from "../operations/types.js";
import { CheckpointStore } from "./store.js";
import type { FileCheckpoint, FileCheckpointEntry, CheckpointFileState } from "./types.js";

function hash(bytes: Buffer | string): string { return createHash("sha256").update(bytes).digest("hex"); }
function missing(error: unknown): boolean { return (error as NodeJS.ErrnoException).code === "ENOENT"; }
function samePath(a: string, b: string): boolean { return path.relative(a, b) === ""; }

export interface CheckpointContext {
  config: CodexProConfig;
  guard: PathGuard;
  workspace: Workspace;
  store: CheckpointStore;
}

function binding(input: CheckpointContext, filePath: string) {
  const file = input.guard.resolve(input.workspace, filePath, { forWrite: true });
  let parent = path.dirname(file.absPath);
  for (;;) {
    try { fs.lstatSync(parent); break; }
    catch (error) {
      if (!missing(error) || parent === input.workspace.root || path.dirname(parent) === parent) throw error;
      parent = path.dirname(parent);
    }
  }
  const canonicalParent = fs.realpathSync.native(parent);
  if (!isSubpath(canonicalParent, input.workspace.root)) throw new CodexProError("Checkpoint parent escapes workspace.");
  const parentIdentity = captureWorkspaceRootIdentity({ root: canonicalParent });
  const target = path.resolve(canonicalParent, path.relative(parent, file.absPath));
  return {
    file, canonicalPath: normalizeRelPath(path.relative(input.workspace.root, target)),
    parentPath: normalizeRelPath(path.relative(input.workspace.root, canonicalParent)), parentIdentity
  };
}

type Binding = Pick<CheckpointFileState, "canonicalPath" | "parentPath" | "parentIdentity">;
function sameBinding(a: Binding, b: Binding): boolean {
  return samePath(a.canonicalPath, b.canonicalPath) && samePath(a.parentPath, b.parentPath) && a.parentIdentity === b.parentIdentity;
}
function sameState(a: CheckpointFileState, b: CheckpointFileState): boolean {
  return sameBinding(a, b) && a.fileIdentity === b.fileIdentity && a.mode === b.mode && a.links === b.links;
}
function assertParent(input: CheckpointContext, expected: Binding): void {
  const parent = path.resolve(input.workspace.root, expected.parentPath);
  if (!isSubpath(parent, input.workspace.root)) throw new CodexProError("Invalid checkpoint parent.");
  assertWorkspaceRootIdentity({ root: parent }, expected.parentIdentity);
}
async function observe(input: CheckpointContext, filePath: string, maxBytes: number) {
  const before = binding(input, filePath);
  let bytes: Buffer | null = null;
  let stat: fs.BigIntStats | undefined;
  try {
    ({ bytes, stat } = await readBoundedRegularFile(before.file.absPath, maxBytes));
  } catch (error) { if (!missing(error)) throw error; }
  if (stat && (stat.mode & 0o7000n) !== 0n) throw new CodexProError("Checkpoint does not support special file permission bits.");
  if (!sameBinding(before, binding(input, filePath))) throw new CodexProError("Checkpoint parent identity changed.");
  const { canonicalPath, parentPath, parentIdentity } = before;
  const state: CheckpointFileState = {
    canonicalPath, parentPath, parentIdentity,
    fileIdentity: stat ? hash([stat.dev, stat.ino, stat.birthtimeNs, stat.nlink].join(":")) : null,
    mode: stat ? Number(stat.mode & 0o777n) : null,
    links: stat ? String(stat.nlink) : null
  };
  return { file: before.file, bytes, stat, state, sha: bytes === null ? null : hash(bytes) };
}
function byteLimit(input: CheckpointContext): number { return Math.min(input.config.maxOperationBytes, input.store.maxBytes); }
async function resolveScope(input: CheckpointContext, paths: string[]) {
  if (!paths.length) throw new CodexProError("Checkpoint requires at least one touched path.");
  const resolvedPaths = new Map<string, ReturnType<PathGuard["resolve"]>>();
  for (const filePath of new Set(paths)) {
    const resolved = input.guard.resolve(input.workspace, filePath, { forWrite: true });
    // Durable scope keys are canonical workspace-relative paths. The guard may
    // label host-scope results with absolute paths for display; those labels
    // must never become checkpoint record keys.
    const scoped = { ...resolved, relPath: displayPath(resolved.absPath, input.workspace.root) };
    const key = await canonicalWriteKey(resolved.absPath);
    const previous = resolvedPaths.get(key);
    if (previous) {
      if (previous.relPath !== scoped.relPath) throw new CodexProError("Checkpoint scope contains ambiguous file aliases: " + scoped.relPath);
      continue;
    }
    resolvedPaths.set(key, scoped);
    if (resolvedPaths.size > input.config.maxOperationFiles) throw new CodexProError("Checkpoint file scope exceeds maxOperationFiles; no mutation was applied.");
  }
  return [...resolvedPaths.values()];
}

export async function createMutationCheckpoint(input: CheckpointContext & { paths: string[]; operationId?: string }): Promise<FileCheckpoint> {
  const workspaceRootIdentity = captureWorkspaceRootIdentity(input.workspace);
  const paths = await resolveScope(input, input.paths);
  const entries: FileCheckpointEntry[] = [];
  const blobs = new Map<string, Buffer>();
  let totalBytes = 0;
  for (const resolved of paths) {
    const current = await observe(input, resolved.relPath, byteLimit(input) - totalBytes);
    totalBytes += current.bytes?.length ?? 0;
    if (current.bytes !== null) blobs.set(current.sha!, current.bytes);
    entries.push({ path: resolved.relPath, beforeSha256: current.sha, afterSha256: null, beforeBlobSha256: current.sha, beforeState: current.state });
  }
  const checkpoint: FileCheckpoint = {
    schemaVersion: 1, id: "chk_" + randomUUID(), workspaceId: input.workspace.id, workspaceRootIdentity,
    createdAt: new Date().toISOString(), ...(input.operationId ? { operationId: input.operationId } : {}),
    state: "captured", entries
  };
  assertWorkspaceRootIdentity(input.workspace, workspaceRootIdentity);
  return input.store.capture(checkpoint, blobs);
}

export async function finalizeMutationCheckpoint(input: CheckpointContext & { checkpointId: string }): Promise<FileCheckpoint> {
  return input.store.transaction(input.workspace.id, async save => {
    const checkpoint = await input.store.get(input.workspace.id, input.checkpointId);
    if (!checkpoint) throw new CodexProError("Unknown checkpoint id: " + input.checkpointId);
    assertWorkspaceRootIdentity(input.workspace, checkpoint.workspaceRootIdentity);
    if (checkpoint.state !== "captured") return checkpoint;
    const entries: FileCheckpointEntry[] = [];
    let totalBytes = 0;
    for (const entry of checkpoint.entries) {
      const current = await observe(input, entry.path, byteLimit(input) - totalBytes);
      totalBytes += current.bytes?.length ?? 0;
      const before = entry.beforeState;
      if (!before || !samePath(before.canonicalPath, current.state.canonicalPath)) throw new CodexProError("Checkpoint target identity changed: " + entry.path);
      // Directory creation is allowed underneath the original parent; deletion
      // may remove an empty directory. A surviving original parent must match.
      try { assertParent(input, before); }
      catch (error) {
        const removedParent = path.resolve(input.workspace.root, before.parentPath);
        const currentParent = path.resolve(input.workspace.root, current.state.parentPath);
        if (current.sha !== null || entry.beforeSha256 === null || samePath(removedParent, currentParent) ||
            !isSubpath(removedParent, currentParent)) throw error;
        try { await fsp.lstat(removedParent); throw error; }
        catch (absent) { if (!missing(absent)) throw absent; }
      }
      if (before.links && before.links !== "1" && before.fileIdentity !== current.state.fileIdentity) {
        throw new CodexProError("Checkpoint cannot restore a replaced hardlink: " + entry.path);
      }
      entries.push({ ...entry, afterSha256: current.sha, afterState: current.state });
    }
    assertWorkspaceRootIdentity(input.workspace, checkpoint.workspaceRootIdentity);
    return save({ ...checkpoint, state: "finalized", entries });
  });
}

export async function restoreCheckpoint(input: CheckpointContext & { operationManager: OperationManager; checkpointId: string }): Promise<OperationReceipt> {
  const checkpoint = await input.store.get(input.workspace.id, input.checkpointId);
  if (!checkpoint) throw new CodexProError("Unknown checkpoint id: " + input.checkpointId);
  assertWorkspaceRootIdentity(input.workspace, checkpoint.workspaceRootIdentity);
  if (checkpoint.state !== "finalized") throw new CodexProError("Checkpoint " + checkpoint.id + " is not restorable in state " + checkpoint.state + ".");
  const resolved = await resolveScope(input, checkpoint.entries.map(entry => entry.path));
  if (resolved.length !== checkpoint.entries.length) throw new CodexProError("Checkpoint contains duplicate scope.");
  const receipt = await input.operationManager.start({ kind: "restore_checkpoint" });
  const restored: string[] = [];
  let attempted: string | undefined;
  let restoredVerified = false;
  try {
    await withFileWriteLocks(resolved.map(file => file.absPath), () => input.store.transaction(input.workspace.id, async save => {
      const latest = await input.store.get(input.workspace.id, checkpoint.id);
      if (!latest || JSON.stringify(latest) !== JSON.stringify(checkpoint)) throw new CodexProError("Checkpoint changed before restoration.");
      assertWorkspaceRootIdentity(input.workspace, checkpoint.workspaceRootIdentity);
      const createdParents = new Map<string, string>();
      const planned: { entry: FileCheckpointEntry; preimage: Buffer | null; stat?: fs.BigIntStats }[] = [];
      let beforeBytes = 0, afterBytes = 0;
      // Preflight all postimages AND all required preimages before any mutation.
      for (const entry of checkpoint.entries) {
        if (!entry.beforeState || !entry.afterState) throw new CodexProError("Checkpoint lacks file identity evidence; use reviewed manual recovery.");
        const current = await observe(input, entry.path, byteLimit(input) - afterBytes);
        afterBytes += current.bytes?.length ?? 0;
        if (current.sha !== entry.afterSha256 || !sameState(current.state, entry.afterState)) {
          throw new CodexProError("Restore refused: " + entry.path + " changed after the checkpointed mutation (content or identity).");
        }
        let preimage: Buffer | null = null;
        if (entry.beforeBlobSha256 !== null) {
          try { preimage = await input.store.readBlob(entry.beforeBlobSha256, byteLimit(input) - beforeBytes); }
          catch (error) { throw new CodexProError("Checkpoint blob unavailable or invalid for " + entry.path + ": " + String(error)); }
          beforeBytes += preimage.length;
        }
        planned.push({ entry, preimage, stat: current.stat });
      }
      for (const { entry, preimage, stat } of planned) {
        const expected = entry.afterState!;
        const original = entry.beforeState!;
        const current = await observe(input, entry.path, byteLimit(input));
        const recreatedParent = current.sha === null && entry.afterSha256 === null &&
          samePath(current.state.canonicalPath, expected.canonicalPath) &&
          createdParents.get(current.state.parentPath) === current.state.parentIdentity;
        if (recreatedParent) assertParent(input, expected);
        if (current.sha !== entry.afterSha256 || (!sameState(current.state, expected) && !recreatedParent) ||
            (stat && (!current.stat || !sameRegularFileSnapshot(stat, current.stat)))) {
          throw new CodexProError("Restore refused: " + entry.path + " changed after preflight.");
        }
        if (entry.beforeSha256 === entry.afterSha256 && original.mode === expected.mode) continue;
        attempted = entry.path;
        let targetBinding: Binding = current.state;
        const verify = () => {
          assertWorkspaceRootIdentity(input.workspace, checkpoint.workspaceRootIdentity);
          if (!sameBinding(binding(input, entry.path), targetBinding)) throw new CodexProError("Restore target identity changed.");
        };
        verify();
        if (preimage === null) {
          if (!current.stat || !sameRegularFileSnapshot(current.stat, await fsp.lstat(current.file.absPath, { bigint: true }))) throw new CodexProError("Restore deletion target changed.");
          await fsp.unlink(current.file.absPath);
        } else {
          if (current.bytes === null) {
            const anchor = path.resolve(input.workspace.root, targetBinding.parentPath);
            const destinationParent = path.dirname(path.resolve(input.workspace.root, targetBinding.canonicalPath));
            if (!isSubpath(destinationParent, anchor)) throw new CodexProError("Restore creation parent escapes its verified anchor.");
            let parent = anchor;
            let identity = targetBinding.parentIdentity;
            for (const component of path.relative(anchor, destinationParent).split(path.sep).filter(Boolean)) {
              assertWorkspaceRootIdentity({ root: parent }, identity);
              input.guard.resolve(input.workspace, path.join(parent, component), { forWrite: true });
              const next = path.join(parent, component);
              await fsp.mkdir(next); // Never adopt a concurrently created directory.
              assertWorkspaceRootIdentity({ root: parent }, identity);
              identity = captureWorkspaceRootIdentity({ root: next });
              createdParents.set(normalizeRelPath(path.relative(input.workspace.root, next)), identity);
              parent = next;
            }
            assertParent(input, expected);
            const next = binding(input, entry.path);
            if (!samePath(next.canonicalPath, expected.canonicalPath) || next.parentIdentity !== identity) throw new CodexProError("Restore creation target changed.");
            targetBinding = next;
          }
          await writeGuardedFile(current.file.absPath, preimage, current.bytes ?? undefined, entry.path, verify, current.stat, original.mode ?? undefined);
        }
        const result = await observe(input, entry.path, byteLimit(input));
        if (result.sha !== entry.beforeSha256 || result.state.mode !== original.mode) throw new CodexProError("Restored content or permissions could not be verified.");
        restored.push(entry.path);
        attempted = undefined;
      }
      let verifiedBytes = 0;
      for (const entry of checkpoint.entries) {
        const current = await observe(input, entry.path, byteLimit(input) - verifiedBytes);
        verifiedBytes += current.bytes?.length ?? 0;
        if (current.sha !== entry.beforeSha256 || current.state.mode !== entry.beforeState!.mode) throw new CodexProError("Restored checkpoint postconditions changed before completion.");
      }
      restoredVerified = true;
      await save({ ...checkpoint, state: "restored" });
    }));
    return await input.operationManager.complete(receipt.id, { paths: restored, items: restored.length, note: "restored " + checkpoint.id });
  } catch (error) {
    if (restoredVerified) throw new OperationReceiptUnconfirmedError(receipt.id, error);
    const affected = [...restored, ...(attempted ? [attempted] : [])];
    const message = "Restore " + receipt.id + " failed" + (affected.length ? "; partial or uncertain changes require reconciliation" : " before any file change") + ": " + String(error);
    try {
      await input.operationManager.fail(receipt.id, new CodexProError(message), {
        paths: affected, items: restored.length, reason: affected.length ? "restore_partial_or_uncertain" : "restore_preflight_failed",
        note: "Verified restored paths: " + restored.length + (attempted ? "; uncertain path: " + attempted : "")
      });
    } catch { /* Keep original operation ID for reconciliation if its receipt could not be updated. */ }
    throw new CodexProError(message);
  }
}
