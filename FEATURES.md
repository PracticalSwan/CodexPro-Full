# Features

CodexPro Full exposes MCP tools according to the running configuration and workspace policy. Inspect `server_config`, `tool_surface_diagnostics` and `effective_policy` before relying on a capability.

**On this page:** [Access modes](#access-modes) · [Configuration](#configuration-reference) · [MCP tools](#mcp-capabilities) · [File access](#file-access-and-search) · [Execution](#execution-and-verification) · [Optional capabilities](#optional-capabilities) · [Limits](#resource-limits)

## Architecture and scope

CodexPro Full is a local MCP server and launcher. See [Getting started](GETTING_STARTED.md) for installation and requirements. MCP clients (ChatGPT, Claude Desktop and ZCode) discover the advertised tools, submit structured arguments, and receive bounded results. The server resolves the workspace, applies capability and path policy, executes the operation locally, and returns evidence. With the default OpenAI transport, the official tunnel-client forwards requests to the loopback HTTP server; no public project listener is needed. Alternative HTTP transports and local stdio use the same underlying tool implementations.

| Layer | Responsibility |
| --- | --- |
| Launcher | Saved workspace profiles, runtime ownership, transport startup, diagnostics and manual lifecycle |
| MCP transport | Tool discovery, session management, request/response delivery; client-controlled rendering and approval UX |
| Workspace and policy | Canonical allowed roots, explicit workspace selection, capability gates, resource limits |
| Operation layer | File operations, Bash, Git, checks, durable receipts, optional integrations |

The client is responsible for choosing appropriate tools and asking for authorization when required. CodexPro Full does not provide model inference, an unrestricted remote shell, a persistent AI conversation, or a replacement for OS-level isolation. See the [MCP transport specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) for the protocol layer and [Domain setup](DOMAIN_SETUP.md) for networking.

## Access modes

| Setting | Options |
| --- | --- |
| Tool surface (`--tool-mode`) | `minimal`, `standard` (default), `full` |
| Write mode (`--write`) | `workspace`, `handoff`, `off` |
| Bash mode (`--bash`) | `safe`, `full`, `off` |
| Workflow (`--mode`) | `agent`, `handoff`, `pro` |

The settings are independent: a larger tool surface does not automatically grant Bash, writes, Git push or access to additional roots.

**Access profiles (v0.37.0 and later):** select an access profile locally for one launch with `--access-profile safe|full|unrestricted`. Existing Bash Full alone retains legacy file scope. v0.37.1 additionally supports a locally saved per-workspace preference.

| Access profile | Native filesystem scope | Shell behavior |
| --- | --- | --- |
| Safe | Existing restricted configured-root scope | Safe by default; shell-off independently supported |
| Full | Ordinary generated/dependency files inside exact configured workspace roots | Broad guarded Bash with informational advisories |
| Unrestricted | OS-accessible authorized host scope: explicit absolute paths work for ordinary operations without registering directories or switching the selected project | Same guarded Bash plus first-class PowerShell and CMD runtimes on Windows; independent operation gates remain |

An explicit Unrestricted start requires `--root` and HTTP authentication. The corrective candidate discovers accessible mounted filesystem roots at launch (drive letters and the primary volume on Windows, filesystem root on POSIX). An absolute path outside the selected workspace is governed by its authorized scope root, which is opened automatically without changing the selection; host-scope results are labelled with absolute paths and inherit no unrelated project's policy, and a directory with its own workspace policy must be opened so that policy applies. New local reviews of Unrestricted need no host-directory list. Earlier saved scoped preferences remain narrow until explicitly reviewed again; legacy explicit launch scope flags retain their narrower behavior. The ordinary independent project list remains saved for Safe and Full. The `o` status page distinguishes active and saved profiles and links to the independently credentialed local editor; it supports exact project-root review, Bash runtime (including PowerShell and CMD on Windows), executable and global preference settings. Shared HTTP Settings cannot grant access authority. Unrestricted does not grant unchecked shell, OS elevation, protected-state access or independent consequential-operation authorization. New Windows drive mappings may require a manual relaunch.

**Workspace policy applicability by profile:** numeric limits and analysis limits from a workspace policy are enforced in every profile. Repository tool rules, mode and capability restrictions and blocked globs are enforced in Safe, Full and legacy Full; under Unrestricted they are not applied — `effective_policy` reports `policy_applicability.access_rules: "not_applied"` with `resource_limits: "enforced"`. Operator launch gates, environment blocked globs, protected-location rules and policy-boundary checks stay enforced in every profile, and denials name their origin (`restriction_origin` in structured errors).

**Command approval flow (Full/Unrestricted):** commands the classifier maps to RequireApproval (recursive directory cleanup, selective Git maintenance, machine-hive registry mutations and imports, security-service state changes, update-delivery service configuration, service deletion and security-descriptor changes, machine power state, Defender policy, PowerShell execution policy, scheduled-task registration, storage destruction, destructive synchronization) are held pending an explicit operator decision. Exact-file removal, non-recursive directory cleanup, package/cache pruning, ordinary service administration and script-file execution (`powershell -File`, like node/python/npm-run) execute at the advisory or warn tier by default. An opt-in script-execution gate, off by default, upgrades shell heads that run a script file (`powershell`/`pwsh -File`, or a positional script operand in the bash/sh/dash/zsh/ksh and powershell/pwsh families) to the `script_execution` approval category; payload forms (`-Command`, `-c`) keep their own inspection, `-File -` (script from standard input) asks as uninspectable, and interactive heads stay advisory. Enable it per launch with `--script-approval on`, `CODEXPRO_SCRIPT_EXECUTION_APPROVAL`, `codexpro settings user-default --script-approval on`, or the launcher editor's Global-preferences checkbox; the gate reaches classification only under Full/Unrestricted. Compound commands aggregate the enumerable consequences of every approval-class part; a set above the 16-target bound is a hard denial rather than a truncated approval. The tool result carries the approval id, category, reason and expiration, and opens with a warn-first "# Double-check before approval" block carrying a bounded structured risk context (risk, reversibility, verify checklist) composed from every approval-class category in the command, so the agent can re-verify the request before asking the operator; the launcher receives the one-time 128-bit loopback confirmation credential privately and exposes Pending approvals through its `a` shortcut or `codexpro approvals --root <launcher-workspace>` in a separate local terminal, including headless launchers. The latter uses a generation-bound local opener and a short-lived approval-only editor. Standalone servers retain the local console fallback; launches without an available approval interface refuse new review-required requests. The requesting client can track its own unanswered requests through the read-only `approval_status` tool and withdraw one through `approval_cancel`; both are connection-scoped — other connections' requests surface only as a count, or as bare state without command details when addressed by id, and cancellation resolves a request (denied or expired) without ever granting authority or retracting an operator decision. Each HTTP session is one connection: a client that re-initializes its session between calls arrives as a new connection and sees its own earlier requests as foreign (refused closed, details hidden) — the request then completes through the operator launcher or auto-expiry, never through the reconnected client. Expired requests are resolved automatically by a bounded server-side sweep (default ten-minute expiration, five-minute sweep). Credentials never appear in model-visible tool output. The confirmation page shows the exact command, working directory, pinned target identities, affected words and reason. Confirming or denying at the local page records the decision; re-running the exact command proceeds only after consumption re-verifies, inside one record lock, the affirmative decision, the full binding (command text, tool type, canonical working directory, execution arguments, target identities, Git HEAD context for Git verdicts, operation identity, workspace identity, policy fingerprint) and live target state — a changed file, a replaced directory, or a moved repository HEAD voids the approval. Files bind full content hashes within a 256 MiB bound and larger targets refuse approval creation instead of under-binding; directories bind stable directory-object identities; non-filesystem verdicts bind the execution-context directory while their affected words stay on the page. Replay, expiry, wrong-command, wrong-tool, wrong-directory, wrong-arguments, wrong-operation and wrong-policy bindings all fail closed, idempotent receipts are reconciled before approval is requested or consumed, and the decision never comes from model text or tool arguments. Modern-client version-negotiation probes are counted informationally, and id-bearing sessionless retries surface as `missing_session_reinitialize` — a client-must-reinitialize signal — rather than generic failures. HTTP sessions bind to the credential class that created them, and admin configuration writes (`POST /admin/profile`) require the local credential: tunnel-class clients keep full delegated tool access but cannot mutate runtime settings or trigger local-token persistence.

**Unrestricted host-maintenance tools:** `file_info` (metadata only), `create_directory` and `move_path` (guarded, receipted, never overwriting, same-volume; identity-checked), and `list_host_processes` (read-only pid, parent when available (null on Windows), name, start time, CPU and memory; command lines, arguments, environments, executable paths and account names are never collected; never signals). `start_workspace_process(interactive)` with `send_process_input` provides bounded owned interactive sessions with incremental output, status and cancellation. Stops carry measured timing (`cleanupDurationMs` cumulative teardown work across the bounded termination attempts, `settleDurationMs` stop request to observed exit) and truthful degradation notes when the Windows fork-layer sweep cannot verify a cleared tree.

Both expanded profiles retain protected state, hardlink and identity validation, bounded guarded search, specialized readers, literal-file Git staging and bounded content-producing Git scope. Shell advisories on accepted commands are informational, not consent; hard denials and high-impact authorization remain. `settings show` reports next-launch defaults; `status` reports the active profile. No implicit expansion of an existing saved preference or OS elevation. Use `codexpro settings set --access-profile full` (or `unrestricted` with explicit local review) in a local terminal to remember the preference. Plain `codexpro start` restores it; an explicit start flag overrides it once. See [usage workflows](docs/usage-workflows.md). Check the installed version and running configuration before using these options. A saved or inherited Bash setting can take precedence over the expanded profile's Full Bash default; explicitly select `--bash full` only for trusted work.

| Mode | Intended use | Boundary |
| --- | --- | --- |
| Minimal | Low-overhead editing and inspection | Core tools only; no expectation of advanced orchestration |
| Standard | Ordinary development and verification | Structured context and supported process/check tools |
| Full | Advanced engineering workflows | Additional Git, data, recovery and opt-in tools, subject to policy |
| Agent | Direct workspace development | Workspace write is the launcher default in agent mode |
| Handoff / Pro | Planning or context exchange | Handoff-only write default; no generic workspace mutation |
| Safe Bash | Recognized development commands | Command rules; trusted project scripts still run as code |
| Full Bash | Trusted local development | Host-user authority with accident-prevention guards |
| Bash / write off | Read-oriented investigation | Corresponding execution / mutation tools are disabled |

The default launcher profile is Standard, Agent, Safe Bash, with workspace writes. A policy can reduce permissions even for a saved Full profile.

Tool availability depends on the selected mode, optional capabilities and effective policy. Full Bash is trusted host execution, not an OS sandbox. See [Security](SECURITY.md).

## Configuration reference

Use the interactive setup or `settings set` for persisted workspace choices; use start flags for deliberate overrides. For ordinary launcher options, explicit CLI flags take precedence over nonempty environment values, then saved profile values, then the per-user global preference and built-in defaults. Additional allowed-root settings are composed separately. A workspace policy can only tighten the resulting capabilities.

| Launcher flag | Default / meaning |
| --- | --- |
| `--root` | Current working directory; choose the intended project |
| `--project` | Additional explicit roots; `settings set --project` saves them |
| `--allow-root` | Additional explicit roots for this launch; local `settings set --access-profile full --project <dir>` saves reviewed independent project roots, Unrestricted needs no additional directories; explicit historical launch scope flags retain narrow compatibility |
| `--mode` | `agent`; alternatives `handoff`, `pro` |
| `--tool-mode` | `standard`; alternatives `minimal`, `full` |
| `--write` | `workspace` in agent mode; `handoff` otherwise; `off` disables writes |
| `--bash` | `safe`; alternatives `full`, `off` |
| `--bash-runtime` | `auto`; Windows `native-bash` or explicit `wsl` |
| `--bash-executable` / `--git-executable` | Explicit executable path overrides |
| `--bash-transcript` | `auto`; `compact` or `full` |
| `--bash-session` / `--require-bash-session` | Optional matching shell label |
| `--codex-sessions` | `off`; opt in to `metadata` or `read` |
| `--host` / `--port` | `127.0.0.1` / `8787` |
| `--tunnel` | `openai`; see [HTTP alternatives](DOMAIN_SETUP.md) |
| `--openai-tunnel-id` / `--tunnel-client` | Tunnel identity and optional executable path |
| `--tool-cards` / `--analysis` | `on`; disable for plain results or reduced analysis |
| `--goals` / `--codegraph` / `--lsp` | Off unless enabled |
| `--artifact-export` / `--local-service-probe` | Off unless enabled |
| `--script-approval <on\|off>` | Require approval when a shell head runs a script file; inline `-c` payloads keep their own inspection; default off |
| `--allow-git-push` / `--inherit-env` | Off unless enabled; grant only when needed |
| `--auto-update` | On by default through user preference |
| `--headless` | Noninteractive launch without prompts, clipboard, browser or control panel |
| `--no-profile` | Ignore saved project profile for the launch |

### Settings and configuration surfaces

Four surfaces configure a runtime, each with a distinct scope:

- **Launcher local settings editor** (press `o` in the launcher, then **Settings**): the saved workspace profile — access profile, project roots, Bash and Git executables and runtime — plus per-user **Global preferences** (startup auto-update, default local-service probe, script-execution approval gate), hooks switches under **Settings > Hooks**, and the **workspace policy editor**, which writes `.codexpro-policy.json` (resource limits, analysis limits, blocked globs, important files, recommended verification, tighten-only mode and capability selections, v2 tool rules) with identity-checked saves validated by `codexpro policy validate`.
- **Server `/setup` Settings form**: next-launch connection and execution choices — tunnel, host and port, workflow, tool, write and Bash modes, Codex session access, Bash transcript, feature toggles and CodeGraph/LSP executables.
- **Advanced environment reference** (a `/setup` workbench panel): every `CODEXPRO_*` environment-configurable knob with its live value, default and accepted range, plus copy-ready launch recipes. It is a read-only reference — environment knobs are launch infrastructure, never web-writable.
- **The workspace policy document** (`.codexpro-policy.json`): per-workspace limits, blocked paths, important files and tool rules; it can only tighten. See [workspace policy](docs/workspace-policy.md).

Where a setting exists at several layers, an explicit launch flag wins, then a nonempty environment value, then the saved workspace profile, then the per-user global preference or built-in default; a workspace policy can only tighten the result.

### Saved settings and launch overrides

Save the desired next-launch profile, then review it:

```bash
codexpro settings set --tool-mode standard --bash safe --write workspace
codexpro settings show
```

For inspection-only operation, select `--write off --bash off` and an appropriate tool surface. For a trusted project requiring advanced tools, select `--tool-mode full` and separately enable only required options. Never use Full Bash to bypass workspace policy or an OS-level permission requirement.

The raw server has additional settings in [Resource limits](#resource-limits) and `config.example.env`. These are operator configuration, not settings agents should raise automatically.

## MCP capabilities

| Area | Tools |
| --- | --- |
| Unified entry | `codexpro` (discover actions with `action=list_actions`) |
| Workspaces | `open_current_workspace`, `open_workspace`, `list_workspaces`, `workspace_snapshot`, `workspace_events` |
| Files and search | `tree`, `read`, `read_many`, `search`, `search_many`, `find_files`, `view_image`, `inspect_workspace` |
| Context | `instructions_for_path`, `gather_context`, `prepare_subtask_context`, `codex_context`, `codexpro_inventory`, `load_skill` |
| Editing | `write`, `edit`, `apply_patch`, `import_file` |
| Transactions and recovery | `prepare_change_set`, `apply_change_set`, `operation_status`, `revert_operation`, `restore_checkpoint` |
| Execution | `bash`, `start_workspace_process`, `workspace_process_status`, `read_workspace_process_output`, `stop_workspace_process` |
| Verification | `run_checks`, `verify_changes`, `start_checks`, `start_verification` |
| Durable jobs | `job_status`, `list_jobs`, `read_job_output`, `cancel_job`, `resume_job` |
| Continuity | `save_task_snapshot`, `load_task_snapshot` |
| Git inspection | `git_status`, `git_diff`, `show_changes`, `git_history`, `git_show`, `git_blame`, `package_graph`, `change_impact` |
| Git publication | `preflight_changes`, `git_stage`, `git_commit`, `git_push` (when enabled) |
| Code intelligence | `code_intelligence_status`, `codegraph_sync` |
| Codex history | `codex_sessions`, `read_codex_session`, `search_codex_session`, `read_codex_session_around` |
| Documents and data | `inspect_archive`, `extract_archive`, `read_document`, `read_notebook`, `inspect_table`, `inspect_dependency` |
| Artifacts and scratch | `export_file`, `scratch_artifact` |
| Testing Labs | `challenge_tests`, `simulate_contract` |
| Local services | `probe_local_service` |
| Goals | `propose_goal`, `approve_goal`, `start_goal`, `goal_status`, `list_goals`, `pause_goal`, `resume_goal`, `cancel_goal`, `review_goal`, `project_goal` |
| Handoffs | `handoff_to_agent`, `handoff_to_codex`, `read_handoff`, `wait_for_handoff`, `export_pro_context` |
| Connection diagnostics | `connection_diagnostics`, `tool_surface_diagnostics`, `server_config`, `project_trust_status`, `local_telemetry`, `activity_log`, `codexpro_self_test`; `connection_diagnostics` reports arrivals, dispatches, failures by reason, sessionless-probe counts, and sanitized stale-session detail splits (`missing_session_kinds` by method and retirement origin, plus `recent_expected_session_churn`) that separate known-removed client-lifecycle churn from suspect traffic, with retention visibility (`http_session_ttl_ms`, `oldest_idle_session_ms`) for bounded session expiry (see [connection verification](docs/usage-workflows.md#connection-verification)) |

## Workspace identity and context

`open_current_workspace` opens the configured root; `open_workspace` selects an explicitly allowed project. Any explicit native directory may be opened, including application-state homes such as the Codex CLI home (decision D-046): credential-shaped values stay redacted, blocked-glob files stay refused, and a codex-home-rooted open carries a nonblocking safety advisory. Keep the returned `workspace_id` and supply it on subsequent calls. An implicit selected workspace belongs to the MCP session, not necessarily the ChatGPT conversation. Omission is distinct from an explicit invalid selector: blank roots/IDs and conflicting root/path aliases are rejected. Workspace-scoped calls retain their resolved target across asynchronous hooks and concurrent selection changes. Relative paths and working directories resolve against that workspace, not the terminal that launched the client. `list_workspaces` separately reports active configured project roots, filesystem volumes and legacy host scopes, availability, session-opened roots, selection and saved next-launch preferences. Opened descendants have bounded availability checks; unchecked entries are explicit. Discovery does not recursively search the filesystem. `open_workspace` accepts an exact unambiguous configured directory `name` or an explicit fully qualified native root (including `~/` expansion), not both. Saved-only roots are not granted by discovery. Selection is committed only after successful orientation; check `selection_applied` and `selected_workspace_id` before relying on implicit selection. Configured and opened root objects are revalidated within the running registry. Durable IDs remain path-derived and alone do not establish cross-restart identity. New job, batch, snapshot, receipt, checkpoint and Goal records capture directory-object identity; execution and recovery reject missing or mismatched identity evidence. Historical records remain inspectable. A task snapshot lacking evidence has unknown freshness. This is not OS isolation.

Use `instructions_for_path` before a mutation. Instruction discovery combines the selected nonempty user-level instructions under `CODEX_HOME` with repository and nested instructions for the target. `codexpro_inventory` and `load_skill` expose available local context and skills without requiring the agent to assume their locations.

`inspect_workspace` builds a bounded map of languages, project types, entrypoints, symbols and relationships. `gather_context` ranks evidence using task, symbol or change strategies, can include nearby tests/recent Git changes, and accepts byte/token targets. These are relevance aids, not complete static analysis. Follow continuation tokens when the response reports incomplete enumeration; read the original source before editing.

## File access and search

| Operation | Key inputs | Result / limitation |
| --- | --- | --- |
| `read` | `path`, `start_line`, `end_line`, `max_bytes` | Numbered text, SHA-256 and truncation evidence |
| `read_many` | `items`, `max_total_bytes` | Separate per-item results under an aggregate budget |
| `search` | `query`, `path`, `glob`, `regex`, `max_results` | Bounded matches; optional symbol/reference/impact intent |
| `search_many` | Multiple search requests | Batched evidence, not an unbounded filesystem scan |
| `find_files` | Name/path search | Candidate files for further inspection |
| `view_image` | Workspace image path, `max_bytes` | PNG, JPEG, GIF or WebP; no automatic resizing |

Search uses Ripgrep when available; otherwise lexical search and supported regex queries fall back to JavaScript regex semantics. Regex syntax can therefore differ between backends. Generated/dependency directories and other blocked paths are not automatically searchable. Limit queries to meaningful files; truncation does not establish absence.

The live schemas describe the precise accepted inputs. For instance, this is a bounded search argument object:

```json
{"query":"createServer","path":"src","glob":"**/*.ts","max_results":20}
```

The examples in this guide omit `workspace_id` for readability; pass the returned ID when using a shared runtime.

## File mutation and recovery

`write` takes complete file content, `edit` replaces exact text, and `apply_patch` accepts a targeted patch. Supply `expected_sha256` where supported after reading the file; a concurrent change must be reconciled rather than overwritten. For exact replacements, `expected_replacements` guards the intended match count. Use `overwrite:false` for a new file when collision would be unsafe.

`prepare_change_set` records a bounded set of text replacements without changing files. `apply_change_set` rechecks all preconditions and policy before applying. The operation journal returns an `op_*` receipt; supported file mutations also create a `chk_*` checkpoint. Idempotency keys on supported mutations avoid replaying the same operation when its delivery is ambiguous. They are not a general deduplication mechanism for shell commands.

Inspect `operation_status` after a lost or uncertain response. `revert_operation` and `restore_checkpoint` are conditional recovery operations, not repository resets; neither should replace a fresh diff review. See [checkpoints](docs/checkpoints.md) and [transaction recipes](docs/usage-workflows.md).

## Execution and verification

The shared accident-prevention guard checks direct commands in Safe and Full Bash, including recognized nested invocations and selected destructive operations. Workspace policy applies to each requested batch resource and to managed process, verification and Goal launches. Trusted project hooks can be created, reviewed, enabled and revoked locally; editing hook configuration does not grant trust. Each configured hook (project and global built-in) can be individually disabled and re-enabled through `codexpro hooks project list/set-hook` and `codexpro hooks global list/set`; switches persist in the local saved profile, apply only to trusted configurations, and never grant trust. The guided local editor's Settings > Hooks view shows each project hook and the built-in global staged-commit safety switch with configured, trusted and enabled states, keyboard-accessible toggles and the fingerprint display; it manages switches only and never grants trust. See [workspace policy](docs/workspace-policy.md) and [hooks](docs/hooks.md). These controls are bounded safeguards, not an OS sandbox.

`bash` runs a bounded command in a workspace-relative directory. It reports structured termination, exit status, output and truncation evidence. Native Windows Bash automatically uses a framed UTF-8 stdin transport for long or quote-heavy commands instead of passing them as oversized process arguments. Both `bash` and `start_workspace_process` accept at most 100,000 UTF-16 code units, subject to the existing safety inspection and execution limits. Incomplete or malformed frames are rejected before evaluation. Individual nested native executables still have their own argument limits; use heredocs or inspected workspace scripts for larger program bodies. The host result reports `commandTransport` (`argv` or `framed-stdin`). Windows auto mode prefers Git for Windows; WSL is an explicit selection. Under the native Windows Bash runtime, bare PowerShell cmdlet names (`Clear-RecycleBin -WhatIf`) classify by exactly the same tiers as their wrapped or PowerShell-runtime spellings — service control, Defender policy, execution-policy, registry-provider, scheduled-task and machine power cmdlets fire in every dialect — but the shell cannot resolve them (exit 127 `command not found`); invoke PowerShell through an explicit nested invocation such as `powershell -NoProfile -Command "..."`, or select the PowerShell runtime. The non-executing `command_classification` tool returns the same verdict, category, advisories and risk context the `bash` tool computes before execution — nothing is run, no approval request is created, no state changes, and the surface is structured-only: the rendered "# Double-check before approval" block appears on the execution path's pending result, not in the preview.

| Execution primitive | Suitable use | Evidence and recovery |
| --- | --- | --- |
| `bash` | Short, bounded command | Exit status, redacted transcript, operation receipt |
| `start_workspace_process` | One long-running command | `proc_*` handle; status, cursor-based output, stop |
| `run_checks` / `verify_changes` | Trusted existing project checks | Selected check IDs, check results, bounded repair evidence |
| `start_checks` / `start_verification` | Long verification | Durable `job_*` status and bounded output; supported cancel/resume |
| Goal tools | Dependent multi-stage work | Approved task graph, isolated worktree, review fingerprint |
| Batch continuation | Large bounded inspection | Repeat the same request with its continuation token; no background execution |

Calling `run_checks` without IDs discovers eligible checks; it does not accept arbitrary shell text as a check. `verify_changes` selects relevant checks from changed paths and can be called with `run:false` to inspect the selection first. A passed tool call does not imply its test command passed; inspect the actual exit and verification outcomes. See [task workflows](docs/usage-workflows.md#long-running-work-and-recovery).

Verification result status and source freshness are distinct. No selected checks yields not_run and ok:null; it never implies a successful test. Changed or incomplete source evidence requires revalidation. Verification sequences stop on unverified native exit or cleanup; unresolved checks remain in the incomplete result. Resume validates saved check descriptors and prior result evidence before admitting a worker. Task snapshots include server-captured identity when available and remain advisory; a stale or unknown snapshot cannot grant authorization. Workspace event cursors require rebaselining after coverage or policy changes.

## Git and repository intelligence

Use `git_status`, `git_diff` and `show_changes` to distinguish working tree and staged content; `git_history`, `git_show` and `git_blame` provide revision evidence. `package_graph` and `change_impact` help scope review and verification. Their results remain bounded and should be checked against project manifests and affected source.

Publication is explicit. `preflight_changes` checks selected paths; `git_stage` requires the expected HEAD and explicit files; `git_commit` requires the expected branch, HEAD and complete staged set; `git_push` requires separately enabled permission and expected branch/HEAD. No Goal, handoff or ordinary edit authorizes publication by itself. See [Git workflow](docs/usage-workflows.md#git-publication).

## Structured project evidence

| Tool | Input / use | Boundary |
| --- | --- | --- |
| `read_document` | PDF, DOCX, PPTX or XLSX | Bounded extracted text/metadata, not a rendered layout or macro execution |
| `read_notebook` | Jupyter notebook, zero-based cell range or selected indices | Cell sources and optional existing output summaries; no kernel execution |
| `inspect_table` | CSV, TSV, JSONL or NDJSON | Bounded rows, schema/type and quality counts, numerical summaries and deterministic samples |
| `inspect_dependency` | Direct Node dependency name and owning package path | Workspace-local installed package evidence; no arbitrary dependency-tree browsing or package execution |
| `inspect_archive` / `extract_archive` | ZIP path and new destination for extraction | Entry, expansion and compression-ratio limits; blocked paths and unsafe links rejected |
| `import_file` | Supported ChatGPT attachment reference, destination, optional expected hash | HTTPS file reference validation, byte limits, overwrite disabled by default |
| `export_file` | Workspace-relative file | Bounded embedded resource; explicit opt-in required |
| `probe_local_service` | Loopback HTTP URL, GET or HEAD, timeout and body cap | No arbitrary remote host, credentials, redirects, proxies or custom headers |

These tools avoid launching full applications for routine evidence collection. For example, use notebook output summaries to inspect previous execution, then run actual notebook tests separately if needed. A bounded table sample is not an exhaustive dataset audit.

## Continuity, optional intelligence and diagnostics

`save_task_snapshot` stores a strict task goal, inspected files, verification, decisions and remaining work; `load_task_snapshot` restores that evidence. It does not store arbitrary prompts or private reasoning. `workspace_snapshot` and `workspace_events` report bounded workspace state and changes. A snapshot is not a backup.

`code_intelligence_status` distinguishes built-in analysis from configured CodeGraph/LSP providers. `codegraph_sync` is for an existing index; CodexPro Full does not silently install an absent provider. Provider readiness is distinct from permission to synchronize the index; read-only sessions can report a healthy provider. A stale or missing index does not mean source files are absent. Use direct reads when coverage is incomplete. External CodeGraph providers can exceed a client's time or output limits when one query dumps several large files; keep queries scoped to single symbols or files, and rely on built-in analysis, which stays operational regardless.

Codex session tools are local history readers, not controls for a live agent. Metadata mode lists sessions; read mode permits bounded transcript/search access. Confirm the selected session and current repository state separately.

For diagnosis, compare `server_config` (effective runtime settings), `tool_surface_diagnostics` (advertised vs expected tools), `effective_policy` (workspace restrictions), `connection_diagnostics` (transport lifecycle) and `codexpro_self_test` (environment checks). `activity_log` is per-workspace evidence; `local_telemetry` reports aggregate metrics. None substitutes for actual command/check evidence.

## Optional capabilities

- CodeGraph and LSP provide additional code intelligence; normal file search remains available without them.
- Codex session access can expose metadata or readable history when enabled.
- Artifact export, Goals, Git push, unrestricted environment inheritance and local-service probing are separately gated.
- Bash supports automatic, compact and full transcripts. The per-call override changes presentation, not execution.
- Selected tools provide rich cards; rendering and retention are controlled by the MCP client.
- Docker execution is optional and bounded to supported workspace-process operations. In the development candidate, detached Goal and verification-job start/resume are host-only and unavailable under Docker selection; existing record inspection and cancellation remain subject to their ordinary gates.
- Enable only needed capabilities. The launcher supports `--analysis on|off` (on by default) and `--codegraph`, `--lsp`, `--artifact-export`, `--goals`, `--allow-git-push`, `--local-service-probe`, `--script-approval` and `--inherit-env` with explicit on/off values. The latter options default off unless configured. The tool surface and effective policy still apply.
- [Testing Labs](docs/testing-labs.md) provide bounded counterfactual test variants and reproducible offline contract fixtures; they do not replace real project tests.

## Resource limits

These are default server ceilings, not a promise that every tool returns that much data. The selected tool, client schema, workspace policy and runtime configuration may impose smaller limits. Byte counts below are decimal.

| Environment variable | Default | Applies to |
| --- | ---: | --- |
| `CODEXPRO_MAX_READ_BYTES` | 180,000 | Text reads |
| `CODEXPRO_MAX_WRITE_BYTES` | 1,000,000 | Individual file writes |
| `CODEXPRO_MAX_SEARCH_RESULTS` | 200 | Search results |
| `CODEXPRO_MAX_OUTPUT_BYTES` | 120,000 | Retained Bash response |
| `CODEXPRO_MAX_BASH_OBSERVED_OUTPUT_BYTES` | 16,000,000 | Runaway output termination ceiling |
| `CODEXPRO_MAX_BASH_TIMEOUT_MS` | 600,000 | Bash timeout cap; configurable up to 900,000 ms |
| `CODEXPRO_MAX_WORKSPACE_PROCESSES` | 8 | Concurrent managed processes |
| `CODEXPRO_MAX_PROCESS_OUTPUT_BYTES` | 2,000,000 | Retained managed-process output |
| `CODEXPRO_MAX_OPERATION_FILES` | 128 | Transaction file ceiling |
| `CODEXPRO_MAX_OPERATION_BYTES` | 20,000,000 | Transaction byte ceiling |
| `CODEXPRO_MAX_IMPORT_BYTES` / `CODEXPRO_MAX_EXPORT_BYTES` | 5,000,000 each | Attachment import / resource export |
| `CODEXPRO_MAX_ARCHIVE_ENTRIES` | 1,024 | ZIP inventory |
| `CODEXPRO_MAX_ARCHIVE_EXPANDED_BYTES` | 100,000,000 | ZIP extraction ceiling |
| `CODEXPRO_MAX_DOCUMENT_BYTES` | 20,000,000 | Document input |

See `config.example.env` for operator configuration examples; `server_config` and `effective_policy` report the running values. The source defaults live in `src/config.ts`. Prefer narrow requests and output cursors over raising limits indiscriminately.

## Guides

[Setup](GETTING_STARTED.md) · [Task workflows](docs/usage-workflows.md) · [Workspace policy](docs/workspace-policy.md) · [Testing Labs](docs/testing-labs.md) · [Checkpoints](docs/checkpoints.md) · [Hooks](docs/hooks.md) · [Activity log](docs/activity-log.md)
