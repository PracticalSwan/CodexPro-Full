# Workspace policy

CodexPro Full can load an optional `.codexpro-policy.json` from the root of each opened workspace. The file is local project policy: it can make the active global/profile configuration more restrictive, but it cannot grant new access or authority.

## Format

Schema version 1 remains supported. Version 2 adds ordered `toolRules` and preserves version 1 fields. Unknown fields are rejected.

| Area | Fields |
| --- | --- |
| Project context | `blockedGlobs`, `importantFiles`, `recommendedVerification` |
| Modes | `bashMode`, `writeMode`, `toolMode`, `codexSessions` |
| Capability gates | `analysisEnabled`, `allowGitPush`, `codeGraphEnabled`, `lspEnabled`, `artifactExportEnabled`, `goalsEnabled` |
| Resource ceilings | `limits`, `analysisLimits`; includes read/write/search/process/check/operation/archive/document/export ceilings and `maxGoals`, `maxGoalTasks`, `maxGoalWorkers` |

### Example: restrict a workspace

```json
{
  "version": 1,
  "blockedGlobs": ["private/**"],
  "importantFiles": ["AGENTS.md", "package.json"],
  "recommendedVerification": ["npm run build", "npm run smoke"],
  "bashMode": "safe",
  "writeMode": "handoff",
  "limits": {
    "maxReadBytes": 120000,
    "maxBashTimeoutMs": 120000
  }
}
```

## Precedence and safety

Global/CLI/profile configuration establishes the ceiling. Workspace policy is applied after that configuration and uses the more restrictive value for modes and the lower value for numeric limits. Incompatible effective ceilings are rejected rather than raised: `maxBashObservedOutputBytes` must exceed `maxOutputBytes`. Extra blocked globs are additive. Unrestricted in the corrective candidate permits reviewed native filesystem access but retains workspace access restrictions and both resource-limit families. Opening a descendant of a policy-bearing directory or accessing a nested policy-bearing project through its parent is refused; open the governing workspace explicitly. Operator blocked globs remain applicable within authorized filesystem roots. `allowedRoots`, HTTP/tunnel authentication, host/port authority, credentials, and publication authority cannot be changed by workspace policy.

A missing policy preserves previous behavior. A malformed, invalid UTF-8, oversized (> 65,536 bytes), non-regular, changing, or symlinked policy fails closed when the workspace is opened. Policy contents are cached for the lifetime of an MCP session. A fresh HTTP session reads the current policy; an existing session keeps its snapshot. HTTP setup and admin status/settings report the last initialized session's snapshot (or a next-session preview before any session initializes), not a guarantee about every session. They fail closed with `503 workspace_policy_unavailable` if the current policy cannot be safely loaded. Correct the policy locally and reconnect. Restart CodexPro Full to reload policy for all sessions.

Use the read-only `effective_policy` MCP tool to inspect the configured/effective modes, limits, additional blocked globs, important files, and recommended verification. It intentionally omits absolute workspace paths, tokens, and secret-bearing configuration. `policy_sha256` identifies the loaded policy document (null if absent), and `policy_applicability` separately reports access-rule and resource-limit applicability: numeric limits are `enforced` in every profile, while access rules are `enforced` in Safe, Full and legacy Full and `not_applied` under a deliberately selected Unrestricted profile (with a note explaining that operator gates, protected paths and protected-operation checks remain). Absolute path arguments are governed by the workspace guard rather than workspace-relative rules; a policy `deny` on resource `*` still matches them. `policy_snapshot` identifies the reporting scope, loaded and on-disk SHA-256, and freshness (`current`, `changed`, or `unavailable`). A missing valid policy has a null hash; `unavailable` is not equivalent to absence. A changed disk hash does not reload or grant authority to an existing session.

New mutations and execution admission require current policy evidence, including after asynchronous hooks. Changed, unavailable or incompatible snapshots refuse new effects; read-only diagnostics and applicable recovery/status controls retain existing authorization. Restoring the exact loaded policy bytes may return freshness to current; a different document requires a new session, not automatic hot reload. Unrestricted's repository access-rule exemption remains intentional, while numeric ceilings and mandatory safeguards remain applicable. Unrestricted absolute-path mutation and launch requests bind their governing scope before lifecycle hooks; a cross-root move checks both source and destination scopes. A stale unrelated selection does not restrict a current governing scope. This does not bypass nested policy boundaries or resource ceilings.

### Evaluate a policy change

Before changing a policy, compare the current `effective_policy` against the intended profile and scope. For example, if a launcher enables Full Bash and workspace writes, the sample version 1 policy reduces them to Safe Bash and handoff-only writes for that workspace. A broader profile or a differently ordered rule cannot restore a capability denied by a higher-level guard. A project policy is configuration, not instructions that grant authority.

After an operator-authorized manual relaunch, reopen the workspace, inspect `effective_policy` and verify the intended capability with a harmless read-only operation. Do not edit the policy solely to make an existing denial disappear.

## Version 2 action/resource rules

Version 2 may add `toolRules` entries with `action`, `resource`, and `effect` (`allow` or `deny`). Rules are evaluated in declaration order and the last matching rule wins for each resource. No matching rule preserves the already-authorized global/profile behavior; an `allow` rule therefore never enables a tool or capability that is otherwise disabled.

### Resource matching

| Resource | Matching format |
| --- | --- |
| Filesystem | Workspace-relative POSIX-style paths |
| Bash | Normalized full command text |
| Git push | `remote/branch` |

- `write` is an umbrella restriction for `write`, `edit`, `apply_patch` and `apply_change_set`. Tool-specific rules participate in declaration order; the last matching rule wins.
- `prepare_change_set` is non-mutating and can be governed independently. Application rechecks every stored target; a denied member rejects the transaction before mutation.
- `read_many` inherits `read` rules for each path; `search_many` inherits `search` for each requested root. Search rules govern roots, not every returned descendant. Use `blockedGlobs` for directory-wide exclusion; blocked directories also exclude descendants.
- `start_workspace_process` inherits Bash rules. Verification checks and Goals authorize discovered commands at launch/resume. In the v0.37.0 development candidate, detached jobs and Goals bind their launch to the effective policy/configuration digest; resume requires matching evidence (including limits, profile and policy document identity). A changed or missing digest requires a new approved Goal or verification run; it does not grant authority or discard prior results. The `codexpro` supertool uses the same evaluator.

### Limits of policy

Policy is not a sandbox for trusted scripts or already-running workers. Interactive `ask` effects remain unsupported and are rejected; an MCP SDK version does not prove the client supports server-driven approvals. Authority remains allow/deny only.

### Example: action and resource rules

```json
{
  "version": 2,
  "toolRules": [
    { "action": "write", "resource": "generated/**", "effect": "allow" },
    { "action": "write", "resource": "secrets/**", "effect": "deny" },
    { "action": "bash", "resource": "npm run *", "effect": "allow" },
    { "action": "git_push", "resource": "origin/release-*", "effect": "deny" }
  ]
}
```
