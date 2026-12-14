# No-clobber and overwrite guarantee review — 2026-12-12

Read-only defect-hunting review of filesystem no-clobber and overwrite guarantees. Reviewer edited nothing except this report. All findings cite source actually read; platform claims were verified with runtime experiments in the system temp directory (Node 22, Windows 10.0.26300, NTFS).

## Task

Audit no-clobber / overwrite guarantees in `src/fsOps.ts`, `src/entryOps.ts`, `src/importOps.ts`, `src/operations/changesets.ts`, `src/checkpoints/ops.ts`, `src/archiveOps.ts`; verify identity-check binding (`sameRegularFileSnapshot`, bigint ino guards, hardlink `nlink` handling). Documented position under review: only cooperating writers (same `withFileWriteLocks` keys) are serialized; non-cooperating same-user processes are out of scope for serialization but in scope for detection/refusal where the codebase already achieves it.

## Status

Complete. One P2 finding (moveEntry publication window), four P3 findings (false-success / receipt-integrity / residual-window class). Identity binding verified sound. Verification suites run under the shared lock — see Verification.

## Findings

### F1 (P2) — moveEntry rename can silently replace a destination created during the publication window

- Where: `src/entryOps.ts:252-256` (in-lock absence check then `fsp.rename`), guarantee claimed at `src/entryOps.ts:205-207`, `:228-229`, `:252-253`.
- Guarantee as implemented: rename-only move that "never overwrites": pre-check destination `lstat` (line 228), in-lock re-check (line 252), rename (line 256), post-verify moved identity and source-gone (lines 264-268). Runs under `withFileWriteLocks([source, destination])` (line 242).
- Break scenario: a non-cooperating same-user process creates the destination between the in-lock `lstatOrNull` (line 252) and `fsp.rename` (line 256). `rename(2)` on POSIX and libuv `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` on Windows both silently replace an existing file — verified locally: `fsp.rename(file, existingFile)` succeeded and destroyed the previous content; `fsp.link` refused with EEXIST on the same paths. For directory moves, POSIX `rename` also replaces a concurrently created empty directory; Windows directory-over-directory rename fails closed (verified EPERM). Cooperating writers are fully protected (same canonical lock key via `canonicalWriteKey` fallback for the not-yet-existing destination). Post-rename identity verification (lines 264-268) cannot detect this: the rename legitimately produces the source's identity at the destination; the victim is unknown.
- Why in scope: the codebase already treats second-process publication races as no-clobber refusals elsewhere — `writeGuardedFile` publishes via exclusive `fsp.link` with the explicit comment "fails if the destination was created by another process. Never fall back to overwrite rename" (`src/fsOps.ts:148-150`), and `finalizeImportFile` uses link → `COPYFILE_EXCL` fallback with EEXIST refusals (`src/importOps.ts:304-325`). `scripts/no-clobber-smoke.mjs:25-29` injects a real second-process creator at the publication boundary and asserts refusal for file creation. `scripts/entry-ops-smoke.mjs` covers only a pre-existing destination (lines 145-148) and source-vanish (lines 180-201); there is no destination-appears-at-the-boundary injection for `moveEntry`.
- Severity: P2 — silent content destruction of the victim file, no refusal, no receipt trace; non-cooperating-only, window is the check→rename gap.
- Smallest fix (regular-file moves only): attempt `fsp.link(source, destination)` first — atomic, fails EEXIST if the destination appeared (convert to the existing "Destination already exists; move never overwrites" error) — then re-verify source identity and `fsp.unlink(source)`; treat link→unlink-with-source-remaining as a "published at destination; reconcile" error. Fall back to the current guarded rename only on link-unsupported errors (EPERM/ENOSYS/EMLINK/EOPNOTSUPP — mirrors the `finalizeImportFile` fallback), documenting the residual window. Directory moves keep the rename window: no dependency-free atomic no-replace directory rename exists in Node (`renameat2 RENAME_NOREPLACE` is not exposed); on Windows directory destinations already fail closed. Add a `no-clobber-smoke`-style injection test for the move publication boundary.

### F2 (P3) — guarded in-place write reports success without verifying the path still maps to the mutated inode

- Where: `src/fsOps.ts:96-108` (final identity check at line 96, truncate at line 98, write loop lines 100-106, sync line 108; no post-write path verification before return at line 112). Symmetric post-publication verification exists only on the creation path (`src/fsOps.ts:152-155`).
- Guarantee as implemented: identity-bound in-place replace — snapshot + `r+` open, 7-field identity check on both `handle.stat` and path `lstat`, recorded-precondition enforcement via the `existingText` comparison (lines 87-93) and re-check before mutation (lines 95-97).
- Break scenario: non-cooperating interference between line 96 and line 98 (or during the write loop, which takes real time for large content). Verified locally on Windows while the `r+` handle is open: a competitor's `unlink` succeeds (delete-pending) and a re-create at the same path succeeds; `rename` over the open handle fails EPERM; a competitor `rename` of our file away succeeds. In the unlink+recreate sub-case the subsequent `truncate(0)`+write lands on the detached inode, the visible path keeps the competitor's content, and the operation returns success with a computed sha256/diff of intended content (callers such as `writeTextFile` return `sha256(content)`, `src/fsOps.ts:426`, never re-read from disk). POSIX additionally allows rename-over while open. No third-party data is destroyed (the competitor's content survives; the defect is an untruthful success plus a silently unapplied edit — the recorded precondition no longer matches the applied effect).
- Severity: P3 — non-cooperating-only, no victim data loss, but breaks the detection standard the same function sets on its creation path.
- Smallest fix: after `handle.sync()` and before close, `const post = await fsp.lstat(absPath, { bigint: true })` and require the local `sameIdentity(post, initial)`; throw a reconcile-style `CodexProError` on mismatch. Cross-platform, no new dependencies.

### F3 (P3) — changesets revert/rollback completes receipts without post-restore verification

- Where: `src/operations/changesets.ts:123-149` (`restoreRaw`: precondition checks lines 129-135, truncate+write lines 138-145, no post-verify); callers `applyChangeSet` rollback `src/operations/changesets.ts:295-301` and `revertOperation` `src/operations/changesets.ts:339-342` complete receipts (`beforeHashes`/`afterHashes` recorded at lines 343-348) without re-observing restored state.
- Guarantee as implemented: rollback/refusal restores preimages only after `assertMatchesAfter` + `currentState` identity and sha binding; `restoreRaw` re-checks identity (`nlink===1n`, dev/ino/birthtime) and the applied-content sha inside the open handle before truncate.
- Break scenario: same non-cooperating window class as F2 (interference between the in-handle checks and truncate+write) plus a reporting gap: `restoreCheckpoint` re-observes after each restore and refuses unverifiable results (`src/checkpoints/ops.ts:233-234`), while changesets records a completed revert receipt whose `afterHashes` were never verified on disk. A diverged restore would be reported as a successful revert.
- Severity: P3 — non-cooperating-only; receipt-integrity asymmetry against the checkpoint restore path.
- Smallest fix: after each `restoreRaw`, re-run `currentState` and require `sha === change.beforeSha` (existence too), refusing with a reconcile error otherwise; or route `restoreRaw` through `writeGuardedFile` with the applied snapshot as `expectedSnapshot`.

### F4 (P3) — import overwrite publication: verify→rename window and publish-but-failed error context

- Where: `src/importOps.ts:344-345` (`verifyDestination()` immediately before `fsp.rename(stagingPath, destinationAbs)`), error path `src/importOps.ts:353-359`.
- Guarantee as implemented: staged same-directory publication with staging identity binding (lines 332-343), precondition re-verified in-lock (`src/importOps.ts:429-432`), post-rename identity verification (lines 346-349); non-overwrite publication is exclusive link → `COPYFILE_EXCL` with EEXIST refusals (lines 303-325).
- Break scenario (a): a non-cooperating same-user process replaces the destination between `verifyDestination()` and `rename` — the rename then overwrites a file other than the verified one. The user authorized an overwrite, but not of the swapped-in file; the recorded precondition (`sameImportTarget`, lines 293-297) is silently violated. No dependency-free fix exists for rename-based overwrite (a direct `r+` in-place write would close it but changes the publication model); document as residual. Scenario (b): if `fsp.rm(tempPath)` (line 351) fails after a successful verified rename, the thrown error carries only the rm failure — unlike `writeGuardedFile`'s catch, which distinguishes "File was published; reconcile actual state before retrying" (`src/fsOps.ts:158-169`), so the caller cannot tell the overwrite was applied.
- Severity: P3 — (a) non-cooperating-only, documented-position scope; (b) reporting defect after a verified publish.
- Smallest fix: set a `published` flag after the post-rename identity verification and wrap the final rm so a cleanup failure rethrows with publish/reconcile context, mirroring `writeGuardedFile`. No code change required for (a) beyond documentation.

### F5 (P3) — extractArchive rename publishes over a POSIX-concurrently-created empty directory

- Where: `src/archiveOps.ts:86-88` (existsSync + canonical key re-check, then `fsp.rename(scratch.root, checked.absPath)`).
- Guarantee as implemented: extraction never touches an existing destination — refusal at `src/archiveOps.ts:72` under `withFileWriteLocks` (line 71) plus re-check at line 87; scratch staging with per-entry `wx` writes and verified scratch cleanup (`src/archiveOps.ts:79-90`, `src/scratchSafety.ts`).
- Break scenario: on POSIX only, a non-cooperating process creating an EMPTY DIRECTORY at the destination in the check→rename gap gets it silently replaced by `rename(dir→empty dir)`; a file destination fails ENOTDIR (safe); on Windows any directory-over-directory rename fails EPERM (verified locally — fails closed). Impact is limited to loss of an empty directory entry; no file data loss. Cooperating writers fully protected.
- Severity: P3 — narrow, POSIX-only, empty-entry-only.
- Smallest fix: none dependency-free (`rename` is the only atomic directory publish); document the residual POSIX window next to the destination check.

## Identity binding — verified sound (no defect)

- `sameRegularFileSnapshot` (`src/guard.ts:176-180`): binds `isFile` on both sides, `ino !== 0n`, dev, ino, nlink, birthtimeNs, size, mtimeNs, ctimeNs. Including `nlink` means a concurrent hardlink creation invalidates snapshots — correct fail-closed behavior.
- bigint ino guards present at every mutation entry point: `src/fsOps.ts:81` (in-place target), `:124` (staged identity), `src/entryOps.ts:236`, `:249`, `:266` (move source/post-verify), `src/importOps.ts:340-341` (staged), `:382` (overwrite target), `src/stateRecord.ts:31` (bounded read), `src/scratchSafety.ts:17`, `src/guard.ts:24` (directory identity). `canonicalWriteKey` treats `ino===0n` as "not a hardlink" and falls back to realpath keys (`src/fsOps.ts:57`) — fail-safe for locking.
- Hardlink `nlink` handling: changesets enforce `nlink === 1n` at prepare and at every re-check (`src/operations/changesets.ts:78`, `:96`, `:101`); checkpoints hash dev/ino/birthtime/nlink into `fileIdentity` (`src/checkpoints/ops.ts:69`) and refuse replaced-hardlink restores (`:142-144`); the guard refuses writes to `nlink > 1` targets unless verified (`src/guard.ts:676-678`); import refuses `nlink !== 1n` overwrite targets (`src/importOps.ts:382`); bounded reads re-verify snapshots on both ends (`src/stateRecord.ts:14`, `:22`, `:39`).
- Verified sound paths: `writeGuardedFile` exclusive publication (staging ownership via `wx` + dev/ino/birthtime + exact `nlink` stage checks, `src/fsOps.ts:130-135,150-156`); `createDirectory` EEXIST race handling (non-recursive per-component mkdir, EEXIST → accept only real directories, refuse symlink/file, `src/entryOps.ts:143-157` — note raced directories are labeled "created", cosmetic only); `inspectEntry` is strictly read-only (lstat + bounded `opendir` counting with cap/truncation flag, `src/entryOps.ts:65-108`, no mutation); checkpoint restore preflight/re-observe/re-mkdir (non-recursive, never adopts concurrent directories, `src/checkpoints/ops.ts:220`) with the immediate pre-unlink identity re-check (`:207`) leaving only the same non-cooperating lstat→unlink gap class as F2; blob store content-addressed publication with integrity re-check on EEXIST (`src/checkpoints/store.ts:63-76`); `withResourceLease` sorted acquisition and nested borrow are deadlock-free (`src/operations/locks.ts:29-68`); `canonicalWriteKey` converges aliases through realpath plus `hardlink:dev:ino:birthtimeNs` keys (`src/fsOps.ts:53-69`).
- Residual observation (not a finding): `moveEntry` runs `assertDescendantsMovable` outside the lock (`src/entryOps.ts:237`); a non-cooperating writer can add a blocked descendant between scan and rename and it would be carried into the moved tree (still inside the guard-resolved workspace destination). On Windows, directory rename with open/locked descendants fails closed; on POSIX the rename is atomic. No clobber.

## Verification

Run under the shared verification lock (serialized with other agents):

```
node scripts/no-clobber-smoke.mjs && node scripts/entry-ops-smoke.mjs && node scripts/artifact-io-smoke.mjs && node scripts/import-smoke.mjs
```

Real exit codes (wrapper command exit 0; waited on the shared lock behind `qual-release` before starting):
- `node scripts/no-clobber-smoke.mjs` → exit 0 ("no-clobber publication and staging ownership smoke passed")
- `node scripts/entry-ops-smoke.mjs` → exit 0 ("entry ops smoke passed")
- `node scripts/artifact-io-smoke.mjs` → exit 0 ("artifact io smoke passed")
- `node scripts/import-smoke.mjs` → exit 0 ("import smoke test passed")

Evidence mapping note: smoke scripts load `dist/`; all `dist/*.js` mtimes (1797094161) are newer than the newest audited `src/*.ts` mtime (1797089747, `src/guard.ts`), so the suites ran against a build of the reviewed source.

Runtime experiments (system temp, outside the repo; no workspace or protected state touched):
- `fsp.rename(file, existingFile)` → succeeded; previous content destroyed (Windows + POSIX semantics confirmed on this host).
- `fsp.link(file, existingFile)` → EEXIST (no-replace publication confirmed).
- `fsp.rename(dir, existingDir)` → EPERM on Windows (directory destinations fail closed; POSIX window remains for F5).
- With an `r+` handle open on the target: competitor `unlink` + re-create at the same path succeeded, and subsequent `truncate(0)`+write through the handle left the visible path with the competitor's content (F2 evidence); competitor `rename` of the target away succeeded and the write followed the inode to the new location.
- F1 fix feasibility: `fsp.link(src, newDst)` + `fsp.unlink(src)` moved content intact (nlink 2 observed between the two calls) and refused with EEXIST preserving the competitor's content when the destination already existed — the recommended link-first move publishes atomically on this host.

## Cleanup

- Experiment directories were created with `fs.mkdtempSync` under the system temp directory and removed by the experiments themselves (`fs.rmSync` on the mkdtemp handle); the one wrapper directory created for the first experiment (`$TMPDIR/zc-noclobber-evidence`) was created this session and removed after verification. No repo files other than this report were created or modified. No git mutations, no npm commands, no builds, no service or port contact.

## Remaining

- F1 is the only finding that loses third-party data silently; the recommended link-first publication for regular-file moves plus a publication-boundary injection test for `moveEntry` is the highest-value follow-up.
- F2/F3 share one smallest-fix shape (post-mutation identity/sha re-verification) and can be fixed together.
- The P3 window scenarios (F4a verify→rename, F5 POSIX empty-dir, pre-unlink gap in checkpoint deletion restore) are documented-position residuals without dependency-free fixes; recommend recording them explicitly rather than attempting OS-level solutions.
