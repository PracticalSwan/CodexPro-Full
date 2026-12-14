# Classification Investigation — three-verdict model for Full/Unrestricted Bash

Investigation date: 2026-12-14. Read-only investigation; this file is the only artifact written.
Scope: deny inventory and gating for `src/fullAccessSafety.ts`, per-category classification feasibility against the six classification inputs (canonical target, ownership/scope, authorization, recoverability, consequences, reversibility), MCP SDK elicitation support, reusable approval primitives, supertool propagation, Safe-mode isolation.

---

## Task / Status

| # | Investigation item | Status |
|---|---|---|
| 1 | Deny inventory + all callers with mode/profile gating | Done |
| 2 | Classification feasibility per category | Done (table below) |
| 3 | MCP elicitation support (installed SDK, HTTP transport, wiring) | Done — SDK v2 supports it via `inputRequired` results; `elicitInput` push API is deprecated on the 2026-07-28 protocol era |
| 4 | Existing approval-like infrastructure | Done |
| 5 | Elicitation + supertool interaction | Done — ctx is not threaded today; supertool bypass would need explicit work |
| 6 | Safe-mode isolation | Done — the classifier currently runs in Safe mode too; new verdicts must be mode-gated |

---

## 1. Deny inventory

### 1.1 Module structure

`src/fullAccessSafety.ts` (~346 lines) exports only `assertFullAccessSafety(command, dialect)` (src/fullAccessSafety.ts:341-346) and `MAX_BASH_COMMAND_UTF16` (src/fullAccessSafety.ts:4) plus the `SafetyAdvisory` type (src/fullAccessSafety.ts:17-22). `deny()` is module-private and throws `CodexProError("Full Access safety: <reason>. Use a guarded exact-file mutation or an ownership-validated cleanup/reviewed maintenance procedure.")` (src/fullAccessSafety.ts:53-55). Hard denials throw before advisory results can be returned (src/fullAccessSafety.ts:343-345). There are no other callers of `deny()` anywhere in the codebase (it is not exported).

### 1.2 Callers and gating

Sole caller of `assertFullAccessSafety`: `assertBashCommandAllowed(config, command)` at src/bashOps.ts:184, inside src/bashOps.ts:176-205. Gating semantics per mode/profile:

- `bashMode === "off"` → throws before classification (src/bashOps.ts:177-179).
- Dialect is derived from `config.bashRuntime` (`powershell` → `"ps"`, `cmd` → `"cmd"`, else `"sh"`) at src/bashOps.ts:183.
- src/bashOps.ts:184 — `assertFullAccessSafety` runs in **every** enabled mode, including `safe`. Hard denies therefore throw in Safe mode too (verified ordering: the classifier call precedes the safe-mode branch at src/bashOps.ts:187).
- src/bashOps.ts:185 — in `full` mode, the advisory array is returned **only** when `hasExpandedNativeAccess(config.accessProfile)` (profile `full` or `unrestricted`, src/config.ts:9); otherwise advisories are dropped (`[]`). Hard denials still throw regardless of profile.
- Safe mode (`bashMode === "safe"`) additionally applies `SAFE_BLOCKED_PATTERNS` (src/bashOps.ts:114-159, checked :187-196) and the allowlist (`SAFE_ALLOWED_PREFIXES` src/bashOps.ts:64-112 + `startsWithAllowedPrefix` :165-174, enforced :197-204). Safe cannot coexist with the Full profile: src/config.ts:500 (`--access-profile safe cannot use full Bash`); default profile derivation src/config.ts:499-501.

Callers of `assertBashCommandAllowed`:

| Caller | File:line | Mode context |
|---|---|---|
| `runBash` (bash tool) | src/bashOps.ts:608 | gate before spawn; advisories attached to result only when `hasExpandedNativeAccess && bashMode === "full"` (src/bashOps.ts:746) |
| `WorkspaceProcessManager.start` (start_workspace_process) | src/processOps.ts:126 | same advisory attach condition (src/processOps.ts:187) |

Advisory consumers (non-blocking, result metadata only): src/checksOps.ts:31 and :145 (trusted-check results), src/goals/types.ts:18, src/goals/scheduler.ts:6 and :88.

Server status line surfaces `fullAccessSafety: { enabled: config.bashMode === "full", directCommands: true, arbitrarySubprocessContainment: false, scratchArtifacts: scratchAvailable(config) }` at src/server.ts:1978.

### 1.3 Hard-deny sites (reason strings verbatim)

**A. Raw removal commands**

| Site | Trigger | Reason |
|---|---|---|
| src/fullAccessSafety.ts:23 (set) + :164 | `rm, rmdir, unlink, del, erase, rd, ri, remove-item, clear-item, clear-content, clc` (exe basename, extension-stripped :56-58) | "raw removal command" |
| src/fullAccessSafety.ts:165 | PowerShell `[System.IO.File]::Delete` / `[System.IO.Directory]::Delete` head (unquoted) | "direct PowerShell filesystem deletion" |
| src/fullAccessSafety.ts:173-175 | `find ... -delete` | "raw find deletion" |

**B. Destructive synchronization and storage** (src/fullAccessSafety.ts:41-52 `inspectDestructiveUtility`)

| Site | Trigger | Reason |
|---|---|---|
| :43-45 | `rsync --delete`, `--delete-<any>`, `--remove-source-files` (before `--`) | "destructive synchronization" |
| :46 | `robocopy /mir /purge /mov /move` | "destructive synchronization or move" |
| :47-50 | `format`, `format-volume`, `diskpart`, `clear-disk`, `remove-partition`, `initialize-disk`, `clear-recyclebin`, `wipefs`, `blkdiscard`, `mkfs.*` | "potentially destructive storage operation" |
| :49-50 | `vssadmin|wbadmin|cipher` with `delete|clean|wipe` or `/w:` | "potentially destructive storage operation" |

**C. Destructive Git** (src/fullAccessSafety.ts:83-115 `inspectGit`; global-option skip :86-89)

| Site | Trigger | Reason |
|---|---|---|
| :90 | dynamic subcommand word | "dynamic Git subcommand" |
| :103 | `reset`, `rebase`, `filter-branch`, `filter-repo` (any form) | "history or working-tree rewriting Git operation" |
| :104 | `clean` without `--dry-run`/`-n` | "destructive Git clean" |
| :105 | `push` with `--force*`/`-f`/refspec `+`/`:`/`--delete`/`-d`/`--mirror` | "force or deletion Git push" |
| :106 | `branch -D` or `--force` | "forced Git branch mutation" |
| :107 | `commit --amend` | "Git commit history rewrite" |
| :108 | `checkout`/`switch` with force, `--discard-changes`, `-B`, `-C`, or `.` pathspec / `--` | "destructive Git checkout or switch" |
| :109 | `restore` without `--staged`/`-S`, or with `--worktree`/`-W` | "working-tree Git restore" |
| :110 | `rm` without `--cached`/`--dry-run`/`-n` | "working-tree Git removal" |
| :111 | `stash clear|drop|pop` | "Git stash discard or pop" |
| :112 | `worktree remove|prune` without `-n` | "Git worktree removal" |
| :113 | `reflog expire|delete|drop` without `-n` | "Git reflog removal" |
| :114 | `tag --force`/`-f`/`-d`/`--delete` | "forced or deletion Git tag mutation" |

**D. PowerShell reserved variables** (regex :26, mutators set :27)

| Site | Trigger | Reason |
|---|---|---|
| :28-39 `inspectVariableMutation` | unresolved target (dynamic, empty, wildcard) via `Set-Variable`-family | "unresolved PowerShell variable mutation target" |
| :39 | mutating `$HOME`, `$PID`, `$host`, `$error`, `$args`, `$PSItem`, `$_`, `$null`, `$true`, `$false`, … | "reserved PowerShell variable mutation" |
| :132-134 and :154-156 | direct assignment `$host = ...` / `$HOME++` | "reserved PowerShell variable assignment" |

**E. Encoded / opaque / dynamic execution**

| Site | Trigger | Reason |
|---|---|---|
| :138 | `env -S/--split-string` | "opaque env split-string wrapper" |
| :159 | dynamic word in command position | "dynamic command position" |
| :167 | `wsl -e` with no payload | "missing WSL command payload" |
| :184-185 | `eval` / `iex` with any dynamic arg | "dynamic shell evaluation" |
| :191-194 | PowerShell `-ec` / `-EncodedCommand` prefix family | "opaque encoded PowerShell command" |
| :197 | shell `-c` with no payload | "missing shell command payload" |
| :199 | dynamic word inside shell `-c` payload | "dynamic shell payload" |
| :306 | PowerShell call operator with dynamic head | "dynamic PowerShell invocation" |

**F. Uninspectable / ambiguous input** (fail-closed parse errors)

| Site | Trigger | Reason |
|---|---|---|
| :119, :242 | nesting > 12 | "nested command limit exceeded" |
| :209 | depth/length (100,000 UTF-16, :4)/NUL | "uninspectable nested shell command" |
| :71, :77 | ambiguous `$'...'` escapes | "ambiguous ANSI-C escape" / "ambiguous ANSI-C control escape" |
| :222 | redirection without target | "missing redirection target" |
| :244, :279 | unterminated `$( )` / backtick substitution | "unterminated command substitution" |
| :255, :259 | trailing `\` / backtick / `^` | "unterminated shell escape" |
| :268 | unterminated `$'` | "unterminated ANSI-C quotation" |
| :336 | unterminated quote | "unterminated shell quotation" |
| :327, :338 | missing heredoc delimiter | "unterminated here-document" |

**Advisories (non-blocking, `SafetyAdvisory`, reasons at src/fullAccessSafety.ts:9-15):** `shell_wrapper` (:139-149), `system_utility` (:141, :163), `dynamic_arguments` (:160), `custom_script` (:161-162, :202), `compound_command` (:307). Advisory surfacing to callers is itself mode-gated (src/bashOps.ts:185, :746; src/processOps.ts:187).

---

## 2. Classification feasibility per category

Static facts the classifier can obtain today: per-word `{text, dynamic, quoted}` (src/fullAccessSafety.ts:6); exact literal argument strings for non-dynamic words; subcommand/option structure for Git (src/fullAccessSafety.ts:83-115); exe basename after path/extension normalization (:56-58). Static facts it **cannot** obtain: filesystem existence/type/identity of operands, cwd binding (cwd resolves only later at src/bashOps.ts:609 via `guard.resolve`, src/guard.ts:623-672), Git repo state (branch upstream-ness, dirty worktree, reflog depth), directory emptiness, glob expansion results, process/service state. Canonical target resolution for literal paths is achievable by reusing `PathGuard.resolve` (src/guard.ts:623) plus the checkpoint binding pattern (`realpathSync.native` + parent identity capture, src/checkpoints/ops.ts:33-52), but only when the word is non-dynamic, unquoted-wildcard-free and resolvable against the invocation cwd — information the classifier does not currently receive.

| Category (deny site) | Recommended verdict | Recoverability / consequence basis | Extractable target info (static) | Notes |
|---|---|---|---|---|
| Exact-file removal: `rm file`, `Remove-Item file`, `del file` (:23,:164) | **RequireApproval** when target is a single literal, non-dynamic, wildcard-free path resolving inside the authorized workspace/scope root; **HardDeny** otherwise (dynamic, globs, multiple/unknown, protected paths) | Tracked-file content recoverable via Git; untracked recoverable only via pre-mutation checkpoint (src/checkpoints/ops.ts:19-52 can hash+store content) | literal path string; dynamic flag (:6); cwd at gate time (src/bashOps.ts:609); containment via PathGuard (src/guard.ts:623) | Protected-path precedent set exists at src/bashOps.ts:143-145 |
| `rm -r <dir>`, recursive Remove-Item (:23,:164) | **HardDeny** unless the directory is enumerated first; with an exact literal dir + pre-captured checkpoint → **RequireApproval** | Untracked recursive content unrecoverable without checkpoint | dir literal; recursion flag | Enumeration is a runtime step, not static |
| Directory cleanup `rmdir`/`rd` (non-recursive, :23,:164) | **RequireApproval** (candidate for Allow once scope check exists) | Fails harmlessly if non-empty; worst case loses an empty dir node | literal dir path | Windows `rd /s` must be treated as recursive |
| PowerShell .NET deletion (:165) | **HardDeny** (keep) | Method-call semantics, non-standard invocation path | head text only | Same class as wrapper/opaque |
| `find -delete` (:175) | **HardDeny** (keep) | Target set is the predicate result — unenumerable statically | predicate only | Distinct from `find -exec rm` (advisory-wrapped via :176-179) |
| `git reset` (:103) | **RequireApproval** (local branches) | Recoverable via reflog until expiry — `git reset` alone does not destroy objects | subcommand + args fully static (:83-99) | Repo state (dirty worktree) not knowable statically |
| `git rebase`, `filter-branch`, `filter-repo` (:103) | **HardDeny** (keep) | Rewrites commits; collaborator history effects | static args | Matches project no-history-rewrite rule |
| `git clean` (:104) | **RequireApproval** only with exact pathspec + checkpoint; **HardDeny** for broad/`-x` sweeps | Deletes untracked files — no Git recovery at all | pathspec literals present | `-n`/`--dry-run` already allowed (:104) |
| `git push --force` / `--delete` / `--mirror` (:105) | **HardDeny** (keep) | Remote/shared-state destruction; project rule forbids force-push without explicit authorization | remote/branch args static | server.ts `git_push` tool has its own policy resource (src/policyRules.ts:49) |
| `git branch -D` (:106), `tag -d/--force` (:114), `commit --amend` (:107) | **RequireApproval** | Deleted branch/tag commits stay reflog-reachable; amend keeps `ORIG_HEAD` | fully static | Upstreamed-ness unknowable statically → approval message should warn |
| `git checkout/switch --force`, `restore --worktree` (:108-109) | **RequireApproval** with mandatory pre-save (stash/checkpoint), else **HardDeny** | Discarded uncommitted changes are the irrecoverable part; tracked content is in Git | fully static | A checkpoint precondition converts this to approvable |
| `git rm` working-tree (:110) | **RequireApproval** | Tracked deletions recoverable via Git | fully static | `--cached`/`-n` already allowed (:110) |
| `git stash drop/pop` (:111) | **RequireApproval** (drop), **HardDeny** for `clear` | drop: stash commit recoverable via sha/fsck; clear: destroys all stashes at once | fully static | pop-on-conflict semantics worth noting in approval text |
| `git worktree remove|prune` (:112) | **RequireApproval** | remove refuses dirty worktrees unless forced; prune is metadata-only | fully static | |
| `git reflog expire/delete` (:113) | **HardDeny** (keep) | Destroys the recovery path for every other operation | fully static | Note: `git gc --prune=now` is currently NOT denied — same recoverability class, gap worth flagging |
| Package/cache pruning (`npm cache clean`, `pnpm store prune`, `cargo clean`, deleting `node_modules`, `pip cache purge`) | **RequireApproval** (never denied today — currently passes with at most `custom_script` advisory, :161-162) | Caches and lockfile-regenerable dirs are recoverable by design | command + flags static; cache location is convention-derived, not workspace-path-resolvable | `npm -g rm`, `apt remove`, uninstalling system packages → **HardDeny** (system state, not workspace-owned) |
| Windows Registry / config (`reg add/delete`, `setx`, `Set-ItemProperty` on registry providers) | **RequireApproval** for HKCU with export precondition; **HardDeny** for HKLM and protected security state (Defender exclusions, firewall, service disable of security services) | Registry keys exportable/importable; HKLM affects machine-wide state | key path literal usually static | `reg` currently only advisory `system_utility` (:163) |
| System admin — services/processes (`taskkill`, `sc config`, `net stop`, `systemctl restart`) | **RequireApproval** for ordinary services/processes; **HardDeny** for security-state mutations | Process/service state mostly reversible (restart); consequences bounded | exe + args static | Currently advisory only (:163) |
| Storage destruction: `format`, `diskpart`, `clear-disk`, `remove-partition`, `initialize-disk`, `wipefs`, `blkdiscard`, `mkfs.*`, `vssadmin delete`, `wbadmin delete`, `cipher /w` (:47-50) | **HardDeny** (keep all) | Mass-storage destruction is irreversible; canonical target is a physical device, not a workspace-owned artifact; ownership/scope inputs cannot be satisfied | only exe/flag literals | "highest destructive operations" per operator requirement |
| `clear-recyclebin` (:47) | **RequireApproval** (operator listed desktop cleanup) | Contents discarded by explicit intent; irreversible | exe only | Weakest of the storage set; user-requested cleanup is its purpose |
| `robocopy /mir|/purge|/mov|/move` (:46), `rsync --delete|--remove-source-files` (:43-45) | **RequireApproval** with exact literal src+dst and pre-captured checkpoint of dst; **HardDeny** for dynamic operands | Deleted extras recoverable only from backup/checkpoint | src/dst literals; option flags | Standard legitimate backup/cleanup op blocked today |
| PowerShell reserved variables (:26,:38-39,:133,:156) | **HardDeny** (keep) | Interpreter state, not a user-owned target; mutation is accident-prevention, not authorization | target name literal | Maps to "unresolved targets / protected state" — no meaningful approval target exists |
| Unresolved variable mutation target (:38) | **HardDeny** (keep) | Unresolved-target class per operator model | — | |
| Encoded PowerShell (:191-194), `env -S` (:138), dynamic eval (:184-185), dynamic command position (:159), dynamic Git subcommand (:90), dynamic payload (:199), dynamic PS invocation (:306) | **HardDeny** (keep) | The classifier cannot decode/resolve what it inspects → "unresolved targets" | dynamic flag only | Alternative (decode `-EncodedCommand` then re-inspect) is feasible but still runtime-opaque; defer |
| Uninspectable/ambiguous parse failures (:119,:209,:244,:255,:259,:268,:279,:327,:336,:338,:71,:77) | **HardDeny** (keep) | Ambiguity = unresolved classification | — | Fail-closed is correct |

---

## 3. MCP elicitation support (installed SDK)

### 3.1 Installed packages

- Dependencies: `@modelcontextprotocol/client ^2.0.0`, `@modelcontextprotocol/node ^2.1.2`, `@modelcontextprotocol/server ^2.0.0`, `zod ^4.5.4` (package.json:116-118, 123).
- Installed: `@modelcontextprotocol/server` **2.4.0**, `@modelcontextprotocol/client` **2.3.1**, `@modelcontextprotocol/core` **2.3.1**, `@modelcontextprotocol/node` **2.1.2** (node_modules/@modelcontextprotocol/*/package.json).
- This is the v2 split-package SDK speaking two protocol eras: the 2025 era and the 2026-07-28 era (SEP-2577). `mcpRuntimeCapabilities()` in src/mcpCompat.ts:14-21 currently hardcodes `{ sdkLine: "v2", protocolEra: "2025", supportsInputRequired: false, supportsTaskExtension: false }`; scripts/mcp-approvals-smoke.mjs:8-15 asserts exactly that, so wiring approvals requires updating both the capability line and that smoke.

### 3.2 Server-side elicitation: supported, but the push API is era-deprecated

- **Legacy push API exists**: `Server.elicitInput(params: ElicitRequestFormParams | ElicitRequestURLParams, options?) : Promise<ElicitResult>` (server/dist/mcp-BCJHyo7l.d.mts:2238, :3170) and the McpServer tool-handler `ctx.mcpReq.elicitInput` (:2238). **Both are marked `@deprecated ... as of protocol version 2026-07-28 (SEP-2577)` and "Throws on a 2026-07-28-era request"** (server/dist/mcp-BCJHyo7l.d.mts:2228-2239). They work only on 2025-era connections.
- **Modern mechanism (`input_required` result)**: a tool handler returns `inputRequired({ inputRequests: { key: inputRequired.elicit({ message, requestedSchema }) }, requestState })` instead of executing; the client fulfils the embedded `elicitation/create` through its registered handler and **retries the original tools/call** with `inputResponses` plus a byte-exact echo of `requestState` (client/dist/index.d.mts:1940-1960; server docs server/dist/mcp-BCJHyo7l.d.mts:1421-1497, including the exact "Write-once tool requesting confirmation" example at :1467-1487 — a deploy tool that returns `inputRequired({inputRequests:{confirm: inputRequired.elicit({message: `Deploy to ${env}?`, requestedSchema: confirmationSchema})}})` until `acceptedContent` sees `confirm === true`).
- Handler-side reading of the retry: `ctx.mcpReq.inputResponses` (server/dist/mcp-BCJHyo7l.d.mts:2151-2160; values are untrusted, SDK does not validate); helpers `acceptedContent(responses, key[, zodSchema])` with schema-validated overload (server/dist/mcp-BCJHyo7l.d.mts:1488-1512) and `inputResponse(responses, key)` discriminated view `{ kind: 'elicit', action: 'accept'|'decline'|'cancel' }` (:1531-1541).
- **Exports from `@modelcontextprotocol/server`** (server/dist/index.d.mts:1, :810): `inputRequired`, `acceptedContent`, `inputResponse`, `isInputRequiredResult`, `createRequestStateCodec`, `UrlElicitationRequiredError`, plus types `InputRequiredResult`, `InputRequest(s)`, `InputResponses`, `InputResponseView`, `RequestStateCodec`, `ElicitResult`, `ElicitRequestFormParams`, `ElicitRequestURLParams`.
- **Capabilities**: elicitation support is a **client** capability the server checks before sending — a bare `elicitation: {}` client declaration counts as form-mode support (server/dist/src-DdvbAHrR.mjs:488-495, :505-516; `ClientCapabilities['elicitation']` core/dist/auth-Anm-lwWi.d.mts:531+). Violations answer `-32021 MissingRequiredClientCapability` (server/dist/mcp-BCJHyo7l.d.mts:1580-1585). CodexPro creates its `McpServer` with options `{ instructions }` only (src/server.ts:1642) — no server capability blocker for elicitation.
- **requestState integrity (mandatory)**: SDK doc states echoed `requestState` is attacker-controlled and a server letting it influence authorization "MUST integrity-protect it (e.g. HMAC or AEAD)" (server/dist/mcp-BCJHyo7l.d.mts:1432-1438). The SDK ships the primitive: `createRequestStateCodec({ key, ttlSeconds (default 600), bind })` returning `{ mint(payload[, ctx]) : Promise<string>, verify(...) }`; `verify` drops into `ServerOptions.requestState.verify`, failures answer frozen `-32602`; `bind` HMAC-tags method/principal for user-binding (server/dist/index.d.mts:369-415; ServerOptions hook reference server/dist/mcp-BCJHyo7l.d.mts:702).

### 3.3 Transports

- **stdio**: `StdioServerTransport` via `createStdioTransportCompat` (src/mcpCompat.ts:55-57; src/stdio.ts:34-35) — bidirectional; supports server→client requests on the 2025 era and the `input_required` result flow on the 2026-07-28 era.
- **HTTP streamable**: `NodeStreamableHTTPServerTransport` (node/dist/index.d.mts:66-108) created statefully per session with `sessionIdGenerator: () => randomUUID()` (src/http.ts:2835-2844), one `McpServer` per session (src/http.ts:2855-2867), GET SSE handled at src/http.ts:2899-2919. On the 2026-07-28 era the `input_required` flow rides the ordinary tools/call HTTP **response** (result → client-side fulfilment → new POST retry), so it needs **no** server→client SSE leg and works with this transport as-is. On a 2025-era negotiated connection, `elicitInput` would require the client's open GET SSE stream (supported by streamable HTTP but dependent on the host client keeping it open).

### 3.4 Wiring sketch for a bash RequireApproval (exact API surface)

1. Thread the SDK context: today codexpro handlers receive only `args` — the `wrapped` closure in `registerWrappedToolCompat` (src/server.ts:492) and the SDK call seam `sdkServer.registerTool(name, fullOptions, handler)` (src/mcpCompat.ts:44-46) drop the SDK's second `ctx` argument that carries `ctx.mcpReq.inputResponses` / `ctx.mcpReq.requestState()`. Handlers must forward `(args, ctx)`.
2. Mint codec at server creation (src/server.ts:1546): `const approvalCodec = createRequestStateCodec({ key: <server-side secret>, ttlSeconds: 600, bind: (ctx) => ctx.mcpReq.method })`; pass `requestState: { verify: approvalCodec.verify }` via server options (`ServerOptions.requestState.verify`, server/dist/mcp-BCJHyo7l.d.mts:702).
3. In the bash handler (src/server.ts:4556-4570): classify → verdict `require_approval` → build descriptor `{ commandSha256, dialect, cwd, canonicalTargets, scopeRootIdentity, consequenceClass }` → `return inputRequired({ inputRequests: { approval: inputRequired.elicit({ message, requestedSchema: z.object({ approve: z.boolean() }) }) }, requestState: await approvalCodec.mint(descriptor) })`. Do NOT use `ctx.mcpReq.elicitInput` — deprecated and throws on the 2026-07-28 era (server/dist/mcp-BCJHyo7l.d.mts:2228-2239).
4. On the retried call: `ctx.mcpReq.requestState()` → descriptor (verified MAC + TTL + binding); assert `sha256(command) === descriptor.commandSha256` (command unchanged across retry); re-classify; then `const content = acceptedContent(ctx.mcpReq.inputResponses, "approval", z.object({ approve: z.boolean() }))` — `content?.approve === true` → execute; `undefined`/decline/cancel (via `inputResponse`, action `decline|cancel`) → refusal result. Fail closed in every mismatch case.
5. Clients that do not support input_required fulfilment: the option "has no effect on 2025-era connections" (client/dist/index.d.mts:1957-1958) and non-upgraded hosts surface the raw result — the server must treat "no accepted elicitation bound to this exact command hash" as refusal, never execute.
6. Update `mcpRuntimeCapabilities()` (src/mcpCompat.ts:14-21) and scripts/mcp-approvals-smoke.mjs:8-24 (which currently pins `supportsInputRequired: false` and asserts policy effect `ask` fails closed).

---

## 4. Annotation audit

- SDK `ToolAnnotationsSchema` fields: `title: string (optional)`, `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint` — all optional booleans (core/dist/auth-Anm-lwWi.d.mts:2322-2327). All properties are **hints**; "Clients should never make tool use decisions based on `ToolAnnotations` received from untrusted servers" (core/dist/auth-Anm-lwWi.d.mts:2315-2320).
- CodexPro annotation constants (src/server.ts:1500-1504): `READ_ONLY_ANNOTATIONS {readOnlyHint:true, openWorldHint:false, destructiveHint:false}`, `SESSION_READ_ANNOTATIONS` (+`idempotentHint:false`), `LOCAL_WRITE_ANNOTATIONS {readOnlyHint:false, openWorldHint:false, destructiveHint:true, idempotentHint:false}`, `BASH_ANNOTATIONS {readOnlyHint:false, openWorldHint:true, destructiveHint:true, idempotentHint:false}`, `HANDOFF_WRITE_ANNOTATIONS {readOnlyHint:false, openWorldHint:false, destructiveHint:false, idempotentHint:false}` — every field used exists in the current schema; no stale fields found.
- `bash` and `start_workspace_process` register with `BASH_ANNOTATIONS` (src/server.ts:2272, :4554). Per-tool `title` is passed as a registerTool option (e.g. src/server.ts:1947, :2263, :4539 region) alongside `_meta` tool-card keys (src/server.ts:244, :1871-1875).
- The supertool (`codexpro`) deliberately omits static safety annotations because the selected action determines capability (src/server.ts:1866) — relevant for any approval UX that reads annotations: annotations cannot carry the RequireApproval signal for the supertool path.

---

## 5. Existing approval-like infrastructure (candidate primitives)

| Primitive | Location | Reuse for approval binding |
|---|---|---|
| Operation receipts with `idempotencyKeyHash` + `intentHash` | src/operations/types.ts:26-40; hashing and intent-conflict throw at src/operations/manager.ts:54-85; bash tool supplies `idempotency_key` + intent `{command, cwd, timeoutMs, sessionId}` at src/server.ts:4559-4563 | **Primary binding**: an approval can reference the operation `intentHash`; retry execution must hash-match the approved intent (manager already throws on intent mismatch, :66-67) |
| Prepared change sets (`prepared|applied|reverted|failed`) | src/operations/types.ts:63-70 | Existing prepare→review→apply two-phase pattern; a "prepared destructive operation awaiting approval" state fits |
| Mutation checkpoints (per-file canonical binding, parent identity, content hashes) | src/checkpoints/ops.ts:19-52 (`binding()`, `observe()`), server-level wrapper `checkpointedMutation` src/server.ts:1577-1590; `captureWorkspaceRootIdentity`/`assertWorkspaceRootIdentity` imported src/checkpoints/ops.ts:11 | **Recoverability precondition**: snapshot exact targets before an approved removal so the action becomes reversible |
| File write locks | `withFileWriteLocks` src/fsOps.ts (imported src/checkpoints/ops.ts:6; used src/server.ts:1580) | Serialize approval-gated mutations |
| Goal approval workflow (`propose_goal` → `approve_goal(fingerprint)` → `start_goal`) | src/server.ts:4147, :4170-4190; goals/runner.ts imports src/server.ts:78 | Fingerprint-checked explicit approval precedent; an approval fingerprint could bind the classified command |
| Project trust (sha256 fingerprint records stored outside workspace) | src/projectTrust.ts:8-119; `project_trust_status` tool src/server.ts:2042 region | Pattern for durable, workspace-external authorization records |
| Operator-only local settings editor + "Local approval required" copy-exact-command review flow | scripts/local-project-settings.mjs:1-17 (never mounted on the tunneled MCP app); review UI src/http.ts:427-432 and clipboard completion src/http.ts:2015-2017 | Human-in-the-loop approval precedent for operator-side confirmation outside the model channel |
| Challenge confirm flag (`confirm: z.boolean()` "Explicitly authorize...") | src/challengeTests.ts:22-23 | Weak in-request self-authorization precedent — not sufficient as operator approval, but shows the schema pattern |
| Scratch registry with identity receipts | src/scratchSafety.ts:10-110 (`createScratch`, `assertReceipt`, `removeScratch`, `ScratchRegistry`) | Disposable-target cleanup with identity verification |
| Workspace policy rules (`allow`/`deny` only) | src/policyRules.ts:3; `ask` effect fails closed per scripts/mcp-approvals-smoke.mjs:17-24 | An approval gate could be introduced as a new effect only together with the fail-closed smoke update |

**Missing for a full RequireApproval implementation**: (a) a verdict type distinct from `SafetyAdvisory` (current type at src/fullAccessSafety.ts:17-22 has `requiresAdditionalAuthorization: false` hardcoded, :21); (b) per-operation approval storage keyed to an intentHash/codec-bound requestState; (c) ctx threading through tool registration so handlers can read `inputResponses`; (d) an elicitation UI path on hosts that lack input_required support (fallback: refusal, not local-HTTP prompt); (e) updated capability line + approvals smoke.

---

## 6. Elicitation + supertool interaction

- Supertool `codexpro` (src/server.ts:378) resolves the action to the registered validated handler (`registeredToolHandler`, src/server.ts:412-414) and invokes it **in-process**: `result = await handler(childArgs)` at src/server.ts:1924, catching errors into `errorResult` (:1925-1927) and then adding `codexpro_*` keys to `structuredContent` (:1928-1937).
- Registered handlers are wrapped by `registerWrappedToolCompat` with signature `async (args) => {...}` (src/server.ts:492) — **the SDK's second `ctx` argument is dropped** at src/mcpCompat.ts:44-46 → `sdkServer.registerTool(name, fullOptions, handler)` passes `(args, ctx)` but the wrapper discards it.
- Consequences for an approval requirement raised inside a wrapped handler:
  - A thrown deny propagates as an error result (src/server.ts:513-523) — today's behavior.
  - An `inputRequired` result returned by a wrapped handler would flow back through the supertool as its own structuredContent (extra keys added, src/server.ts:1928-1937); the SDK seam re-checks hand-built input_required results (server/dist/mcp-BCJHyo7l.d.mts:1473-1477). But the **retry** delivers `inputResponses` to the *supertool* handler's ctx (if threaded at all — it is not today), not to the wrapped tool; `requestState` binding would bind to the supertool call.
  - Correct wiring therefore requires: forward `(args, ctx)` through `registerWrappedToolCompat` (src/server.ts:492) and `registerCodexTool` (src/server.ts:528 → src/mcpCompat.ts:23-53), and either (i) have the supertool re-dispatch with the retry context, or (ii) simpler and safer: make the supertool refuse `require_approval` actions with an explicit "use the explicit tool" error, since the supertool already omits annotations (src/server.ts:1866) and skips pre-policy resolution deliberately (src/server.ts:1689-1692).
- Policy check note: `workspaceToolPolicyByServer` returns early for `SUPERTOOL_NAME` (src/server.ts:1689-1692) relying on the inner handler to run `assertWorkspaceToolPolicy` — an approval gate placed only in the wrapper would not be re-run by the supertool path unless placed in the inner handler itself.

---

## 7. Safe-mode isolation

- Safe cannot select the Full profile: src/config.ts:500 (`--access-profile safe cannot use full Bash`); profile defaults src/config.ts:499-501; `hasExpandedNativeAccess` = profile `full|unrestricted` only (src/config.ts:9).
- **Critical current-state fact**: `assertFullAccessSafety` runs in **all** bash modes, Safe included (src/bashOps.ts:184) — hard denials are shared behavior today, and Safe then layers its own blocklist/allowlist on top (src/bashOps.ts:187-204). `find -delete` is an example blocked in both layers (src/fullAccessSafety.ts:175 and SAFE_BLOCKED_PATTERNS src/bashOps.ts:148).
- Therefore any verdict-model change inside `src/fullAccessSafety.ts` **will alter Safe-mode outcomes** unless the new logic is parameterized: the RequireApproval branch must be gated to `config.bashMode === "full" && hasExpandedNativeAccess(config.accessProfile)` — the exact condition already used for advisory surfacing (src/bashOps.ts:185, :746; src/processOps.ts:187). Safe mode must keep today's deny set and allowlist byte-identical. The cleanest isolation seam is `assertBashCommandAllowed` (src/bashOps.ts:176-205): it already holds `config` and is the sole classifier entry point.

---

## 8. Open questions for the coordinator

1. **Era strategy**: target only the 2026-07-28 `inputRequired` flow and refuse (fail closed) on 2025-era/legacy clients, or dual-path with deprecated `elicitInput` for 2025-era hosts? SDK marks push elicitation throws-on-2026-07-28 (server/dist/mcp-BCJHyo7l.d.mts:2228-2239); dual-path doubles test surface.
2. **Approval channel when the host client lacks input_required**: accept refusal-only (fail closed), or build a local loopback approval endpoint in the operator editor (scripts/local-project-settings.mjs pattern)? The latter adds a remote-trust-adjacent surface the project rules treat cautiously.
3. **requestState key management**: `createRequestStateCodec` needs a server-side secret (server/dist/index.d.mts:369). Derive from the existing HTTP auth token, or a per-process random key (approvals then expire with process restart — arguably desirable)?
4. **Supertool policy**: refuse `require_approval` actions entirely through `codexpro` (simplest, recommended), or implement full ctx re-dispatch?
5. **`git gc --prune=now` gap**: currently not denied anywhere (absent from src/fullAccessSafety.ts:83-115 and from SAFE_BLOCKED_PATTERNS). Same recoverability class as `reflog expire`. Should the correction brief include it?
6. **Classification scope of cwd**: static target resolution needs the invocation cwd (src/bashOps.ts:609), which the classifier never sees. Brief must decide: resolve targets in `assertBashCommandAllowed` (post-classification, has guard+cwd) rather than inside `assertFullAccessSafety`.
7. **Checkpoint cost**: an approval flow that mandates pre-mutation checkpoints on exact targets (feasible via src/checkpoints/ops.ts) changes runtime behavior (bytes written, receipts); needs operator sign-off in the plan.
8. **mcp-approvals-smoke.mjs** pins `supportsInputRequired: false` and `ask`-fails-closed (scripts/mcp-approvals-smoke.mjs:8-24); both assertions must be consciously flipped with the implementation.
