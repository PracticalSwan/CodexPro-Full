# Workflows

For installation and first connection, use [Getting started](../GETTING_STARTED.md). For the tool inventory, see [Features](../FEATURES.md).

**On this page:** [Runtime](#runtime-management) · [Multiple projects](#multiple-projects) · [Connection checks](#connection-verification) · [Editing](#inspect-edit-and-verify) · [Long-running work](#long-running-work-and-recovery) · [Git](#git-publication) · [Handoffs](#handoff-workflows)

## Runtime management

| Command | Purpose |
| --- | --- |
| `codexpro start` | Start manually from the saved project |
| `codexpro status` | Inspect that workspace's runtime |
| `codexpro doctor` | Diagnose prerequisites and connection |
| `codexpro settings` | Review or edit saved next-launch settings |
| `codexpro stop` | Stop the verified workspace-owned runtime |
| `codexpro profiles list` / `profiles show` | Inspect stored project profiles |
| `codexpro settings set` | Save settings for the next launch |
| `codexpro settings use` | Reuse settings from another profile |
| `codexpro inspect --root . --json` | Bounded local project inspection |
| `codexpro review --root . --staged` | Review staged project changes |
| `codexpro labs` | Discover local testing lab commands |
| `codexpro connection-test --root .` | Separate read-only connection diagnostic; no write or shell tools |

Use `codexpro --help` for flags. The local control page also edits next-launch settings. Stop an existing instance before starting a replacement; CodexPro Full does not automatically restart user-owned runtimes.

### Runtime and profile lifecycle

A workspace profile stores reusable connection choices; runtime records track the actual launch. Editing saved settings does not change the active process. Use `codexpro status --root . --json` for runtime evidence and `codexpro settings show` for next-launch settings. On an uncertain or already occupied port, inspect ownership rather than killing unrelated processes.

The local status/control page can edit the next-launch profile, but trust, publication and user-owned process authority remain explicit. Stop only the verified instance when you intend to replace it. A tunnel reconnection can recover transport without restarting the MCP server; it is not permission to rerun a lost mutation.

## Multiple projects

Prefer one runtime with explicitly allowed roots:

```bash
codexpro settings set --project /path/to/other/project
codexpro settings show
```

Changes apply on the next manual start. Use `--project` on start for a one-off extra root, or `settings set --clear-projects` to remove saved extras. Ask each conversation to call `open_workspace` for its intended project and retain its returned `workspace_id`. ChatGPT conversations do not necessarily map one-to-one to MCP sessions.

In the corrective candidate, explicitly select native filesystem access for one manual launch:

```bash
codexpro start --access-profile unrestricted --root /path/to/project
```

Unrestricted discovers accessible mounted filesystem roots at startup. Ordinary host operations take explicit absolute paths directly: reads, tree, search, writes, edits, guarded `create_directory` and `move_path`, shell working directories and `file_info` are governed by the authorized scope root containing the path — no directory registration and no workspace switch. Host-scope results use absolute paths and inherit no unrelated project's policy; a directory with its own workspace policy must be opened so that policy applies. Numeric workspace ceilings stay enforced; the repository's tool rules, mode restrictions and blocked globs do not bind this profile, while operator gates, protected paths and protected-operation checks remain, and denials name their origin. Newly attached Windows drives may require a manual relaunch. Explicit historical launch scope flags remain narrow for compatibility. Authentication, protected paths, resource ceilings and independent operation checks remain enforced. This mode does not confer publication authority or bypass independent write/tool/Bash settings. Confirm the active selection using `codexpro status` and `server_config`.

**Remember a workspace preference.** After configuring the workspace's tunnel, run the desired command from a local terminal (not through an MCP tool), review the exact access preference and confirm locally:

```bash
codexpro settings set --access-profile full
codexpro start
```

For an Unrestricted workspace preference, use `codexpro settings set --access-profile unrestricted` and explicitly confirm native filesystem access. No separate host-scope list is required. Historical saved scoped preferences retain their existing narrow scope until a new local review is saved. Plain `codexpro start` restores the saved preference; `start --access-profile safe` overrides it once. Use `settings set --access-profile safe` to change the saved preference. Manage saved project roots in the local editor or with the Full project settings; the ordinary list is retained for Safe and Full. `settings show` reports next-launch preferences; `status` reports the current runtime. Bash/write/tool options remain independent. Copying settings to another workspace does not transfer expanded authority or its Full Bash grant. Shared HTTP Settings cannot grant expanded access. Neither local review nor the profile constitutes an OS sandbox.

Press `o` in the running launcher's control panel to open the local status page. Choose **Settings** to edit connection, tool, write, Bash and other supported preferences for the next manual start. Choose **Manage projects and access** in Settings after pressing `o` in the interactive launcher. In the local operator editor, use the drive/location selector or enter any accessible absolute project folder (not necessarily a descendant of the primary workspace). The running roots and saved next-launch roots are shown separately. Use **Include running project roots in draft** to retain the launch-only projects, or add/remove exact project roots, then choose **Review changes → Save reviewed settings**. Plain `codexpro start` from the same primary workspace restores the saved list. Safe, Full and legacy mode use the additional project list; newly reviewed Unrestricted uses native filesystem access and preserves the ordinary project list for other profiles. No extra `--project` arguments are needed after saving. A one-off startup flag does not save that directory automatically. Use **Refresh saved settings** in the dashboard or press `o` again to refresh the dashboard; the active connector is not restarted. The temporary local editor uses a separately generated operator credential, not the shared MCP token. It expires after 30 minutes; reopen from the launcher if needed. Refreshing the same editor tab retains the temporary session; a separate tab without the operator credential is not authorized. The credential is removed from the address and is not saved to persistent browser storage. The local editor also manages Bash runtime and custom Bash/Git executable paths in its reviewed workspace save, plus global automatic-update, default local-service-probe and script-execution-approval preferences in a separate save. Credentials, trusted hook enabling and environment-only resource/backend settings retain their documented local workflows. CLI alternatives remain available. If a save reports that settings changed elsewhere, reload and review the new selection before saving again. If a previously saved project directory is missing or its path no longer resolves as reviewed, a normal launch refuses it rather than silently substituting another directory. From the primary workspace, use `codexpro start --clear-projects` for a one-off launch without the saved extras, press `o`, remove or correct the invalid directory in the local editor and review the save. The one-off flag does not itself change saved settings. A busy settings lock normally means another local save is in progress; retry after it finishes. Transient Windows file-sharing failures during snapshot reads and atomic replacement are retried for up to five seconds per retry operation, with fresh ownership and identity checks for writes; malformed JSON or UTF-8 must be repaired locally. If a crashed writer leaves a lock, inspect its exact path and recorded owner and recover it only after establishing that no writer remains; do not delete locks or temporary files indiscriminately. Maintained writers replace complete JSON files atomically, but older runtimes and outside editors do not cooperate with the locks. This is not an OS isolation boundary and does not silently broaden legacy preferences or bypass shell policy.

For separate runtimes, create separate profiles, use distinct valid OpenAI tunnel IDs and different ports. This separates runtime and connection state, not OS-user authority:

```bash
# In project A
codexpro start --port 8787 --openai-tunnel-id tunnel_A...
# In project B
codexpro start --port 8788 --openai-tunnel-id tunnel_B...
```

Replace the placeholder IDs. Two live launchers cannot share one OpenAI tunnel ID.

## Windows native GPU tools

Keep environment inheritance off unless a task specifically needs it. The v0.37.1 restricted host runner preserves validated Windows installation and temporary-directory paths, including `ProgramFiles` and `ProgramW6432` for NVIDIA NVML discovery. On an older runtime, if `nvidia-smi` fails but the native Windows command works, an explicitly scoped command such as `ProgramFiles='C:\Program Files' nvidia-smi -L` can confirm the missing-directory-variable issue on a standard Windows installation. Verify the real path on nonstandard systems. This does not install a CUDA toolkit, change Docker GPU access or establish GPU compute availability by itself.

## Connection verification

Use read-only calls first, with the desired plugin selected in ChatGPT.

1. `server_config`: confirm root, version/build identity, transport-related settings and Bash/write/tool modes.
2. `open_current_workspace`: confirm the canonical root and retain `workspace_id`.
3. `tool_surface_diagnostics` and `effective_policy`: compare expected and registered tools and inspect workspace restrictions.
4. `git_status` or `tree` (if available): confirm that real project evidence can be read.
5. `codexpro_self_test`: diagnose missing executables or optional integrations when relevant.

If a tool is missing, first check mode and optional flags rather than increasing permissions immediately. An installed package does not guarantee that ChatGPT refreshed its tool schema. Reconnect or refresh the plugin through the current UI after a deliberate profile change and manual launch.

### Approving a classified command

Some commands in the expanded profiles are held for an explicit operator decision instead of running immediately. The tool result then carries `approval_required: true`, the approval id, the category and reason, and an expiration. On the machine running CodexPro Full, press `a` in the interactive launcher or run `codexpro approvals --root <launcher-workspace>` in a separate local terminal (also for headless launches) to open Pending approvals. Specify the root used by the launcher, not an arbitrary pending target. The local opener creates a short-lived approval-only editor; it does not grant authority or change settings. Select the matching approval ID, review the exact command, working directory, pinned targets, affected words and reason, and choose Approve once or Deny. Selecting a request or viewing its page is not approval. The one-time loopback credential is delivered privately to the launcher, not through its captured logs or model-visible output. A standalone server retains its local console fallback; a launcher without an available approval interface refuses new review-required requests before creating them. Only after affirmative approval, re-run the exact same command (do not automatically retry denied or expired requests): the retry proceeds only after the server re-verifies, inside one record lock, the operator's affirmative decision, the complete binding (exact command text, tool type, canonical working directory, normalized execution arguments, pinned target identities, repository HEAD context for Git verdicts, operation identity, workspace identity, policy fingerprint) and live target state — a modified file, a replaced directory or a moved repository HEAD voids the approval and the command fails closed. Compound commands bind every approval-class part's targets, and target sets above the 16-entry bound are hard-denied rather than truncated. Expiry, denial, a changed workspace or a changed policy all fail closed, and idempotent retries with an existing receipt replay that receipt instead of requesting a second approval. The decision is never taken from model text or tool arguments.

Between requesting and deciding, the requesting client can track its own pending requests with `approval_status` and withdraw one with `approval_cancel`. Both are connection-scoped: other connections' requests appear only as a count, or as bare state without command details when addressed by id, and withdrawing them refuses. Cancellation resolves the request (denied, or expired when its expiration already passed) and never grants authority; a cancelled or expired request does not retry — request a fresh approval only if the operation is still intended. Pending requests expire automatically (default ten minutes) and a server-side sweep resolves expired records, so an abandoned request never lingers as authority.

### Reading connection_diagnostics after restarts or reconnects

`connection_diagnostics` separates genuine failures from protocol-expected arrivals. Sessionless probes (a GET or a notification-only POST without a session — restart re-probes, tunnel health checks, reconnect retries) are answered with the protocol-correct 400 envelope and counted as informational `sessionless_arrivals` (`sessionless_get`, `sessionless_notification`), not as failures; modern client version-negotiation probes (`server/discover` before any initialize) are counted the same way as `sessionless_discovery_probe`. A POST that carries a request id but no valid session is a genuine failure: `missing_session` when the client never initialized, or `missing_session_reinitialize` when the client must re-initialize before its request can be dispatched; neither weakens session validation. Unknown, invalid, expired and evicted sessions stay genuine failures. Treat a handful of sessionless arrivals and re-initialize hints after a restart or reconnect as normal client renegotiation; investigate repeated genuine failures instead. Arrivals carrying a session id this runtime itself retired (TTL expiry, capacity eviction, request-ID history exhaustion) are split by sanitized method-level detail counters in `missing_session_kinds` (for example `POST:session_expired`) and count as expected client-lifecycle churn — fully visible in `recent_expected_session_churn`, but not degrading the verdict, because the client only needs to re-initialize. A never-seen id (`never_seen`, reported as `unknown_session`), a response-expecting request with no session header at all (`no_session`, reported as `missing_session` or `missing_session_reinitialize`), and capacity rejections stay degradation signals. A DELETE that arrives without a session header is the OpenAI tunnel client's per-connection cleanup for a session it does not hold: it keeps counting in every failure counter and `missing_session_kinds` detail split, but the verdict weights it as expected client-lifecycle churn alongside the retired-session arrivals, because nothing exists to remove and the 400 envelope is protocol-correct; a response-expecting POST or GET with no session stays degrading. The detail counters never contain session ids, tokens or payloads.

A full retained-session table (`active_sessions == session_capacity`) is not necessarily an outage. `busy_sessions` counts sessions with admitted work, `idle_sessions` counts retained sessions eligible for eviction, and `pending_initializations` counts reserved slots. `session_capacity_blocked` means no idle slot can be reclaimed. `http_session_ttl_ms` and `oldest_idle_session_ms` show how close the oldest retained idle session sits to its bounded expiry: a growing idle count with zero retirements inside the TTL window is normal reconnect churn, and capacity overflow evicts the oldest idle session (a counted expected retirement) while never evicting active work. An MCP diagnostics call itself counts as work; the local admin endpoint observes without pinning a session. Initialization and retirement totals measure actual lifecycle events, distinct from later rejected requests to retired IDs. Keep the bounded idle expiry and eviction policy; never restart an active server or repeat a mutation solely because a response timed out.

### Tunnel prerequisites and failures

The OpenAI tunnel forwards to an authenticated loopback listener (default `127.0.0.1:8787`). The launcher supplies the bearer header to tunnel-client. The Tunnel ID and runtime key are separate. Platform Tunnels Read + Manage permissions are for administration; Read + Use are for the runtime client/tunnel selection. See the [OpenAI tunnel guide](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels).

Start with a small disposable repository and read-only access. For HTTP failures, inspect `connection_diagnostics` to distinguish expired sessions, authentication, capacity and transport interruption. Missing or expired sessions require fresh supported initialization; reconcile operations and Git/file state before repeating a mutation. Never disable authentication or broaden roots to troubleshoot a refusal.

## Select the correct workspace

For each new MCP session, call `server_config` and `open_current_workspace` or `open_workspace`. Keep the returned `workspace_id` in all subsequent workspace-specific arguments; examples below omit it for readability. Never substitute an old chat's implicit selection. Explicit blank selectors and conflicting root/path aliases are invalid; omit the selector only when deliberately using the current session selection. An in-flight workspace-scoped call retains its resolved workspace even if another request changes the selection. Use `list_workspaces` to discover active configured roots and their availability; volumes and legacy host scopes are not project discoveries, and unchecked descendants are not evidence of accessibility. Saved next-launch preferences are informational, not active grants. Use `effective_policy` to distinguish the session snapshot from the on-disk policy; reconnect when a local policy change must apply. Open by exact unambiguous configured directory name or fully qualified native root (Windows drive-relative and current-drive-rooted paths are not valid grants), and check `selection_applied` before using implicit selection. A superseded orientation can return workspace information without changing the selected workspace. If the ID is unknown after reconnection, reopen the authorized root and reconcile ongoing operation IDs against the selected workspace before continuing. If root identity changed, do not reuse an old operation ID or retry a mutation; review local project configuration and recovery evidence first.

For example, to inspect a TypeScript module:

- `instructions_for_path` with `{"path":"src/service.ts"}` to resolve applicable instructions.
- `gather_context` with `{"target_path":"src/service.ts","strategy":"task","include_tests":true,"max_bytes":30000}` for bounded related evidence.
- `read` with `{"path":"src/service.ts"}` to confirm the actual code and hash. Read matching tests and configuration before editing.

These are MCP tool argument objects, not shell commands. Paths are examples; use the real workspace-relative paths. A context batch that returns a continuation token must be continued with the same query, not treated as a completed inventory.

### Context and result formats

- `target_tokens` estimates evidence-body size at four bytes per token; it is not an exact tokenizer or an MCP-envelope limit.
- `bytes` counts UTF-8 section bodies, bounded by `effectiveMaxBytes`. `deliveredTextBytes` also includes headings and separators. Structured metadata and the MCP envelope add overhead.
- Check `instructionsComplete`, `requiredInstructionSources`, `partialSections` and `truncated` before editing. If instructions are incomplete, call `instructions_for_path` separately.
- For multi-read, `requestedRangeComplete` describes the requested range; `truncated` may still indicate an intentional partial-file range. `endLine` does not include omitted lines.

Legacy result format is the default. Clients exposing structured content can request `result_format: "compact"` on `read_many`, `search_many`, `gather_context` and `prepare_subtask_context`. Compact retains canonical evidence without duplicated text. Partial failures remain explicit. `gather_context` can persist continuation metadata in ordinary mode; connection-test mode is non-persisting. Cache and continuation identity include the effective policy. See the live tool schemas for parameters.

## Inspect, edit and verify

1. Call `server_config` and open the intended workspace. Retain its workspace ID.
2. Resolve `instructions_for_path` for the targets. Gather relevant files, code and Git state before editing.
3. Use `write`, `edit` or `apply_patch` with current source evidence and SHA-256 preconditions where supported.
4. Run the smallest relevant checks and inspect their actual output. Review `show_changes` before publishing.

For coordinated edits, prepare a SHA-guarded change set, inspect its paths, then apply it. Use `operation_status` for ambiguous outcomes; do not blindly repeat writes. A historical receipt with missing or mismatched directory identity is inspection evidence only, not retry authority. Review current workspace state and create a new operation only when appropriate. [Checkpoints](checkpoints.md) explain rollback.

Instruction discovery uses the selected nonempty `AGENTS.override.md` or `AGENTS.md` under `CODEX_HOME` (default `~/.codex`) and project/nested instructions. Returned context is bounded and redacted; an incomplete result is not evidence that no additional instructions exist.

### Transactional edit example

For coordinated changes to two files, first read both with `read_many`. Use their returned SHA-256 values and the complete proposed text in `prepare_change_set`:

```json
{
  "changes": [
    {"path":"src/example.ts","content":"export const answer = 42;\n","expected_sha256":"SHA256_FROM_READ"},
    {"path":"tests/example.test.ts","content":"REVIEWED_TEST_FILE_CONTENT","expected_sha256":"SHA256_FROM_READ"}
  ]
}
```

Replace placeholder strings with actual file content and full 64-character hashes. These illustrative values must not be applied literally to an existing project. Review the prepared paths; then call `apply_change_set` with its returned `change_set_id`. If preconditions fail, reread the affected files and reconcile changes. Do not simply discard the preconditions.

For a single exact replacement, use `edit` with `old_text`, `new_text`, `expected_replacements:1` and the current hash. If a mutation response is lost, inspect its `operation_id` when available; where a tool supports idempotency, retry only the identical request with the original key after reconciling state. A new key represents a new operation. Unfinished receipts are retained separately from the terminal receipt limit; reconcile them if new admission reaches capacity. Recent retired retry-key digests (up to 8,192 per workspace) prevent known expired keys from repeating a mutation. Missing evidence, older expired digests, and receipts removed by older versions or outside CodexPro Full do not establish that a mutation never ran. Never treat missing evidence as retry authorization. Cooperating current runtimes serialize receipt metadata; abandoned transaction locks require local ownership review, not automatic removal. Use conditional rollback only when the user wants the previous touched-file state restored.

A changed or unavailable session policy refuses new mutation/execution admission. Inspect `effective_policy` and reconnect after locally reviewing the policy. A failed or unfinished operation receipt does not establish that the original operation had no effect. Verified effects are preserved if later checkpoint or receipt completion fails. Inspect actual target content/identity, checkpoint and receipt before using a new key or attempting recovery. Revert can restore some files before another fails; reconcile the recorded affected paths and any uncertain attempted path rather than treating multi-file mutations as atomic against external processes. For an Unrestricted absolute-path operation, inspect the governing root's policy rather than assuming the selected workspace governs it; a cross-root move requires both policies to be current.

For Full/Unrestricted shell requests, an ordinary allow or advisory is not an additional approval requirement. `approval_required: true`, `restriction_origin: authorization_required`, and `execution_started: false` identify a pending independent review. Use the existing local approval editor, continue independent authorized work and do not repeat a pending request. Retry the exact binding only after approval. A hard denial identifies its origin and category and does not allocate an execution receipt; it is not approvable as submitted. Correct a demonstrated benign input defect or follow the applicable reviewed procedure, not another tool to evade the refusal. Distinguish an upstream tool/platform refusal (which may never reach CodexPro) from a CodexPro or OS restriction. For security tests, use isolated owned test identities and status-only evidence; do not expose retained credentials in chat, source, receipts or logs.

## Bash transcript selection

The default `auto` returns compact output after normal exit 0 and full output on failure. Request `compact` or `full` explicitly when needed; this only changes presentation. Structured results retain bounded redacted stdout/stderr and termination metadata. Inspect existing output before rerunning a command. Set a saved default with `codexpro settings set --bash-transcript auto` (or `compact`/`full`); it applies on the next launch.

Native Windows Bash can truncate oversized arguments. CodexPro Full keeps the conservative 8,000-unit direct-argument threshold (including UTF-8 and quoting overhead) and transparently switches longer commands to a bounded, framed stdin transport. The complete source is inspected before launch, and a missing terminator or byte-count mismatch prevents evaluation. Both one-shot and managed Bash commands accept at most 100,000 UTF-16 code units. This does not increase the OS argument limit of a nested `python -c`, `node -e`, WSL or Docker invocation; prefer a quoted heredoc such as `python - <<'PY'` for large Python programs, or write and inspect a workspace script. Avoid putting credentials in command text. Use the returned `commandTransport` to distinguish host delivery modes.

Git Bash converts arguments that look like POSIX paths, so native Windows tools invoked with slash switches fail: `robocopy src dst /MIR` arrives as `C:/Program Files/Git/MIR`. Double the leading slash (`robocopy src dst //MIR //L`), quote differently, or prefix the command with `MSYS_NO_PATHCONV=1` when the tool needs its literal switches.

Bare PowerShell cmdlet names do not resolve under the native Windows Bash runtime: `Clear-RecycleBin -WhatIf` exits 127 with `command not found`. Run PowerShell through an explicit nested invocation such as `powershell -NoProfile -Command "Clear-RecycleBin -WhatIf"`, or select the PowerShell runtime for the workspace. Classification is spelling-invariant: the bare form and the wrapped form receive the same verdict, category and tier (dangerous cmdlets such as `Stop-Service`, `Set-ExecutionPolicy` or `Add-MpPreference` ask or warn in both spellings), so `command_classification` is accurate before you choose an invocation. Quote registry paths (`'HKCU:\Software\X'`) so bash preserves their backslash separators — unquoted backslashes are escape-stripped by the shell itself, and the classification preview honestly shows the escape-stripped operand. When only the safety decision is needed, `command_classification` returns the verdict, category, advisories and risk context without executing anything or creating an approval request.

For a bounded command whose successful output is important, for example:

```json
{"command":"git status --short","cwd":".","timeout_ms":10000,"transcript":"full"}
```

Inspect both exit code and termination/truncation evidence. A timeout or a lost client response is not proof that a command had no side effects. Compact mode still preserves structured output subject to retention limits. Full does not mean unlimited output. A configured session guard requires the matching `session_id`; it does not attach to an interactive terminal or another agent.

## Long-running work and recovery

| Need | Mechanism |
| --- | --- |
| Run a command that outlives a tool call | Workspace process; inspect status/output by ID |
| Run verification asynchronously | Durable check or verification job |
| Resume interrupted structured work | Job status and supported resume operation |
| Apply multiple edits together | Prepared change set |
| Recover a task in another session | Task snapshot and current workspace evidence |
| Execute an approved multi-step goal | [Goals](goals.md) |

These are distinct mechanisms, not interchangeable background agents. A batch cursor resumes bounded enumeration; it does not run work in the background. Per-operation limits still apply.

### Managed workspace processes

Choose `start_workspace_process` for an existing long-running project command such as a local development server, with authorized side effects:

```json
{"command":"npm run dev","cwd":"."}
```

This starts a real local process; run it only when authorized and after checking for an existing instance. Keep the returned `process_id`. Use `workspace_process_status` to inspect state and `read_workspace_process_output` with that ID, the previous page's cursor, and a bounded `max_bytes`. Stop with `stop_workspace_process` only for that owned process when requested or no longer needed. Do not reuse a stale process ID as an OS PID. Managed process handles are tied to the owning runtime, unlike durable job records. Concurrent stop requests share one bounded attempt. An unverified stop remains active (`stopping`) with no invented exit timestamp; inspect status and receipts rather than resending signals. Input success means the native pipe write callback confirmed acceptance, not that the child executed the input. Concurrent writes are refused, and an interrupted or timed-out write is marked unverified; do not blindly resend. Direct shell results and new receipts report termination reason, exit observation, signal and cleanup uncertainty. A timeout can return without a confirmed exit; reconcile actual effects and the owning runtime before repeating an operation. A completed receipt records a returned outcome, not necessarily successful execution.

### Trusted verification jobs

Call `run_checks` with no `check_ids` to discover existing checks. Review the returned commands and select only appropriate check IDs. For a short check use `run_checks` with the selected IDs; for a long check use `start_checks` with the same IDs and optional `timeout_ms`. For a change-oriented selection, call `verify_changes` with `run:false` first:

```json
{"changed_paths":["src/service.ts","tests/service.test.ts"],"run":false}
```

Then use `start_verification` with the same reviewed changed paths if the checks will outlive the request. Do not supply arbitrary shell commands to these check tools. Retain the returned `job_id`, inspect `job_status`, and read bounded pages with `read_job_output`. Use the producer's supported `resume_job` only after an interrupted/paused job is reconciled. `cancel_job` checks worker ownership before signalling. Avoid duplicate work when a client disconnects or a job is still running. In the v0.37.0 development candidate, resume requires matching effective configuration and policy evidence; if either has changed or the old evidence is absent, retain prior results and start a new reviewed verification run.

Verification status is passed, failed, not_run or incomplete; a completed request that selected no checks is not a successful verification. A passing build is evidence of that build, not necessarily a test run. Inspect source_evidence and job_status freshness independently of the execution result. Untracked files and assume-unchanged or skip-worktree entries can make Git provenance unknown. Resumed results are conservative when their earlier source state cannot be established. Resume re-discovers the exact saved check descriptors and validates completed-check evidence before admitting a worker. If exit or cleanup is unverified, stop the check sequence, preserve the incomplete result and unresolved check IDs, and reconcile before starting another run. A terminal job record can contain an incomplete result; inspect `complete`, `ok`, `status` and the execution evidence rather than treating `completed` as a passing test.

### Resume after a connection or chat interruption

Start with `workspace_snapshot` and `include_recovery:true`, then inspect relevant operations/jobs and current Git state. For explicit cross-session continuity, save a task snapshot containing a goal, inspected files, verification results, decisions and remaining work; store the returned `task_id`. In the next conversation call `load_task_snapshot` with that ID, then revalidate the source and runtime. A snapshot records task evidence, not a model's reasoning or a complete state backup. Treat an indeterminate operation as unresolved until its effects have been checked.

## Scratch artifacts

In supported Full host-Bash workspaces, call `scratch_artifact` with `{"action":"create"}`. Retain the returned ID. Use preview, then remove by `artifact_id` only after confirming ownership and intended contents. Never use the scratch tool to remove unrelated files. See [Security](../SECURITY.md).

## Testing and inspection

[Testing Labs](testing-labs.md) provide bounded counterfactual tests and offline contract fixtures. Use ordinary project tests for production behavior. Inspect documents, notebooks, tables, images and archives through the dedicated read tools; import attachments in workspace-write mode using supported ChatGPT file references (`download_url`, `file_id`, optional `mime_type`/`file_name`). Arbitrary URLs are rejected; overwrite is off by default.

Optional CodeGraph and LSP can supplement direct reads. Inspect provider status before using it; sync an existing index only when needed. A missing index, partial repository map or fallback search is not evidence that a symbol is absent.

### Bounded data inspection examples

| Tool | Argument example | Next step |
| --- | --- | --- |
| `read_notebook` | `{"path":"analysis.ipynb","start_cell":0,"end_cell":4,"include_outputs":true}` | Verify with actual notebook execution only when authorized |
| `inspect_table` | `{"path":"data/sample.csv","max_rows":1000}` | Inspect data quality and sampling coverage; do not extrapolate unsupported totals |
| `inspect_dependency` | `{"package_name":"typescript","package_path":".","symbol":"CompilerOptions"}` | Confirm the owning manifest declares it and an installed package exists |
| `inspect_archive` | `{"path":"assets.zip"}` | Inspect manifest before extracting; extraction needs a new destination |
| `read_document` | `{"path":"specification.pdf","max_output_bytes":20000}` | Review original layout separately where visual evidence matters |

The paths and package names are examples, not assertions about your project. The effective server and workspace limits can make an inspection incomplete. See [resource limits](../FEATURES.md#resource-limits).

## Git publication

Inspect status and diff, run preflight, stage explicit paths, and commit against the expected branch, HEAD and staged set. Push only to an authorized destination when the capability and policy permit it. [Hooks](hooks.md) describes the optional staged-commit guard.

1. Confirm repository root, current branch, HEAD, staged changes, unstaged changes and target remote. Preserve unrelated changes.
2. Call `preflight_changes` with only intended paths. Resolve findings or report blockers before staging.
3. Call `git_stage` with `paths` and the observed `expected_head`.
4. Inspect the staged diff again, including secrets, paths and verification evidence.
5. Call `git_commit` with `message`, `expected_head`, `expected_branch` and the exact `expected_staged_paths`.
6. For explicitly authorized publication, call `git_push` with `remote`, `branch`, `expected_head` (the new commit) and `expected_branch`. Verify remote HEAD and working tree afterward.

A mismatched HEAD, branch, staged set or publication capability is a stop condition for that operation. Re-read and reconcile; never use a force push, blanket stage or alternative shell command to bypass a failed guard.

## Handoff workflows

Use handoff mode when another authorized local agent will implement a plan. `handoff_to_agent` or `handoff_to_codex` prepares the handoff; `read_handoff` and `wait_for_handoff` inspect its status. Preparation does not launch an agent.

Local terminal-only commands: `codexpro execute-handoff`, `codexpro watch-handoff`, and `codexpro loop-handoff`. See `codexpro --help` for supported agent options, dry-run, bounded review iterations and explicit `--allow-remote-mutations`. Use only trusted local executors and reviewers; remote Git/GitHub mutations are blocked by default.

The default handoff context directory is `.ai-bridge`. Review `current-plan.md`, the current source state and intended executor before launching. Execution is an operator-owned action, separate from the MCP handoff preparation.

| Command | Lifecycle |
| --- | --- |
| `execute-handoff` | Execute the current plan once; bounded timeout and output |
| `watch-handoff` | Watch the plan file for changes; use `--once` for one pass |
| `loop-handoff` | Execute/review iterations; explicit reviewer command, bounded iteration count, optional test command |

Start with `--dry-run` where applicable. The loop expects the reviewer verdict `CODEXPRO_REVIEW=PASS` or `CODEXPRO_REVIEW=FAIL`; on failure a valid next plan is needed to continue. Use explicit operator confirmation and inspect recorded status/diff/log evidence. Reconcile `interrupted` or `orphaned` receipts before retrying external actions. A process exit does not establish that a handoff's proposed changes were correct.

For models without MCP tools, export bounded project context:

```bash
codexpro pro-bundle --root /path/to/repo --copy
```

Review the bundle before sharing. Context export is not a live connection.

## Optional script-execution approval gate

Script-file execution through a shell head (`powershell -File build.ps1`, `bash deploy.sh`) runs with a stated advisory by default — the same tier as `node script.js` or `npm run`. Operators who want an explicit decision before every script file runs can enable the opt-in gate: `codexpro settings user-default --script-approval on` for future profiles, or `codexpro settings set --script-approval on` for the current profile (`off` disables). With the gate on, a shell head that runs a script file asks as `script_execution` before executing; payload forms (`-Command`, `-c`) keep their own inspection and interactive shells are unaffected. An approved script still executes with the host user's authority — read the script before approving it. The gate reaches classification only under Full/Unrestricted — Safe Bash keeps the advisory. Additional enablement paths are the launch flag `--script-approval on`, the `CODEXPRO_SCRIPT_EXECUTION_APPROVAL` environment value, or the launcher editor's Global-preferences checkbox; a saved user default applies at the next manual launch. A `-File -` operand (script from standard input) is treated as uninspectable and asks rather than riding the advisory. When a request is created, decide it from the launcher — press `a`, or run `codexpro approvals` in a separate local terminal; see [approving a classified command](#approving-a-classified-command) for the decision flow and the ten-minute expiry.

## Workspace policy files

`.codexpro-policy.json` in a workspace root carries that workspace's numeric limits, analysis limits, blocked globs, important files, recommended verification, mode and capability ceilings and (in version 2) action/resource tool rules. The launcher local settings editor includes a workspace policy editor for these fields; every save is validated by the packaged policy validator and rolled back if the document is invalid, leaving the previous file unchanged. A policy can only tighten: each numeric limit takes effect only when it is lower than the running value, modes apply only when more restrictive, and blocked globs and tool rules can only deny — never re-enable a capability the profile disables. See [workspace policy](workspace-policy.md).

## Optional local-service probe

Enable only for trusted local services. Use `codexpro settings user-default --local-service-probe on` for future profiles, or `codexpro settings set --local-service-probe on` for the current profile. Use `off` to disable. Full mode is required. Example argument object for an explicitly requested, trusted local development service:

```json
{"url":"http://127.0.0.1:3000/health","method":"GET","timeout_ms":3000,"max_body_bytes":4096}
```

Confirm the service and endpoint first; the tool does not infer ownership or guarantee that GET has no side effects. See [Security](../SECURITY.md) for the request boundary.

## Optional Docker execution

Set `CODEXPRO_EXECUTION_BACKEND=docker` and `CODEXPRO_DOCKER_IMAGE` to an existing local image before launch. See `config.example.env` for resource limits. Default Docker ceilings are 512 MB memory, 1 CPU and 256 PIDs (configurable by the operator). Use only supported workspace-process operations on a verified Docker host. CodexPro Full does not pull images automatically or broaden the mount; Goals remain host-only. In the development candidate, detached Goal and verification-job start/resume tools are unavailable with Docker; use supported synchronous checks or a deliberately selected host profile instead. Inspect or cancel existing records under their normal capability rules.

Check the selected backend and availability first, confirm the image contains the toolchain your project actually needs, and verify output and changes against the mounted workspace. The Docker backend does not automatically reproduce the host environment or grant external network access. An unavailable backend fails closed; do not silently switch to host execution.

## Cards and activity

Rich cards are optional views of selected tool results. Disable them with `--tool-cards off` if desired. The MCP host decides what activity remains visible. A missing card or unknown outcome does not establish that an operation failed. Reconcile the operation receipt, actual target state, and any process or job record before retrying a mutation. An exit-zero Bash command is not itself a passed verification. Missing check outcomes, incomplete runs and stale or unknown source freshness remain distinct. Use [activity log](activity-log.md), operation receipts and task snapshots for their respective recovery purposes.

Session readers report a bounded transcript page, not proof of an entire intact session. Inspect `truncated`, `malformed_records` (omissions within the scanned range), the continuation cursor and any explicit tool-output limit before treating the page as complete. Use `read_codex_session_around` to inspect nearby evidence.
