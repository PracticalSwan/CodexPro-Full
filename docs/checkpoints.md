# File checkpoints and recovery

CodexPro Full creates a durable `chk_*` checkpoint for successful `write`, `edit`, `apply_patch`, and `apply_change_set` mutations.

A checkpoint contains only the paths that operation intended to touch. Capture rejects a scope exceeding the configured file ceiling or containing ambiguous aliases before any mutation. Patch scope is checked against GitÃ¢â‚¬â„¢s parsed destination inventory; unsupported file-mode changes, hard-linked patch destinations or destinations without checkpoint evidence are refused. Existing file preimages are stored as SHA-256-addressed blobs outside the workspace under `CODEXPRO_CHECKPOINT_DIR` (default `~/.codexpro/checkpoints`). Identical preimages are deduplicated.

## Restore behavior

Use the `restore_checkpoint` MCP tool with the checkpoint id returned by the original mutation. Before restoring any file, CodexPro Full validates all affected paths and recorded post-images under its file-write locks:

- recorded workspace directory-object identity must match the current canonical directory; legacy or mismatched identity is not restoration authority;
- every affected path is resolved again through `PathGuard`;
- all current post-mutation hashes, file-object identities, link counts, ordinary permissions and canonical parent identities are checked; all required preimage blobs are verified within the aggregate byte budget before any restoration begins;
- the same file mutation leases used by normal writes are acquired;
- an originally existing file is restored through the normal guarded in-place write mechanism, preserving verified hardlink aliases and restoring ordinary mode bits where supported; unchanged entries are not rewritten;
- a file created by the original operation is deleted only if it still matches the recorded post-image;
- a file deleted by a patch may be recreated from its preimage only if it is still absent.

If the recorded post-image check detects a change, restore refuses before modifying any file. Historical checkpoints without individual file and parent evidence are not automatic restore authority. The subsequent restore writes are sequential, not a filesystem transaction. Each target is revalidated immediately before its write or deletion. A failed receipt identifies verified restored paths and any uncertain attempted path; a partially restored checkpoint is not marked restored. An I/O failure or external same-user race can interrupt recovery; inspect the operation receipt and current file state before retrying.

Write/edit/patch captures are bound to their operation ID. Restore re-observes the complete restored scope within its aggregate byte budget before marking completion. A later checkpoint or receipt persistence failure preserves verified native effects and reports uncertainty; do not assume the original mutation did not occur. Inspect the current files, checkpoint and operation receipt before attempting further recovery.

### Recovery example

After an authorized file mutation, retain its `operation_id` and returned `checkpoint_id`. If the operation was applied but the user requests rollback, inspect current status/diff and the receipt, then call `restore_checkpoint` with `{"checkpoint_id":"chk_ID_FROM_MUTATION"}` and the correct workspace ID. The ID is a placeholder; use the actual returned ID.

If the file has been modified since the checkpoint, do not force restoration. Inspect the intervening changes and use a new, reviewed guarded edit that preserves them. An applied transactional change set also has `revert_operation`, which accepts its `operation_id` and enforces post-operation content and file-identity preconditions, including canonical destination checks. These safeguards are not OS-level filesystem isolation. Neither operation reverses arbitrary Bash commands, remote publication or deployment.

## Scope and security boundary

Checkpoints are intentionally not repository snapshots. They never snapshot or restore the Git index, refs, ignored dependency trees, blocked paths, credentials, or unrelated files, and they never run `git reset` or `git checkout`.

Checkpoint storage relies on local same-user filesystem permissions. The store does not provide encryption or key management. Normal blocked-path checks and secret-write prevention remain authoritative before a checkpointed mutation is allowed.

Capture, finalization and preflight use bounded, identity-checked file reads under the configured file and aggregate byte ceilings. The store limits finalized/restored metadata separately from unfinished captures and uses content-addressed preimages plus compact JSON metadata. Metadata reads validate the record's storage key (workspace and checkpoint IDs), file identity and byte ceiling; blob selectors must be SHA-256 hashes. Malformed metadata is not restoration authority. Terminal-record retention collects only verified preimage candidates that are no longer referenced by any retained checkpoint, including unfinished captures in other workspaces. Cooperating runtimes coordinate reference publication and collection per blob. A malformed, inaccessible or changing inventory defers collection; unknown historical orphan blobs are not swept. Unfinished captures are retained separately and reaching their limit requires reconciliation. These are conservative limits, not a guaranteed total on-disk quota.

## Configuration

```text
CODEXPRO_CHECKPOINT_DIR=~/.codexpro/checkpoints
```

Normally the default should be kept outside project directories. Changing this setting affects new CodexPro Full runtimes only.
