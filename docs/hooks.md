# Trusted project hooks

CodexPro Full can read an optional `.codexpro-hooks.json` from a workspace root. The file is inert until the exact file fingerprint is trusted locally with the CodexPro Full CLI.

## Trust boundary

Trust is stored outside the repository under the per-user CodexPro Full state directory. A trust record binds the workspace canonical realpath and SHA-256 of the exact hook file bytes. Changing the hook file invalidates trust automatically.

MCP exposes only `project_trust_status` for trust inspection. It cannot grant or revoke trust. **Settings > Hooks** surfaces live in two local-only places: the dashboard provides copyable local-terminal commands to inspect, create, add, enable and disable project hooks, and the guided local settings editor (launcher key `o`) provides the management view described below. Neither page executes hooks, runs these commands itself, or grants trust remotely.

## Manage project hooks

Run these commands in your local terminal for the intended project:

```bash
codexpro hooks project status --root /path/to/repo
codexpro hooks project init --root /path/to/repo
codexpro hooks project add --root /path/to/repo
codexpro hooks project enable --root /path/to/repo
codexpro hooks project disable --root /path/to/repo
```

| Command | Behavior |
| --- | --- |
| `status` | Inspect configuration and current trust |
| `init` | Create a new configuration; refuse to overwrite an existing file |
| `add` | Add a hook interactively, or provide event, executable and arguments |
| `enable` | Review and trust the exact configuration; noninteractive mode requires the reviewed `--sha256` |
| `disable` | Revoke trust, including for malformed configuration, without deleting the file |

| `list --json` | Report the configuration path, trust and fingerprint, and each hook with its stable id, event, command, arguments and individual disabled state |
| `set-hook --id <id> --off|--on` | Persist an individual disable/re-enable switch for one configured hook in the local saved profile; the switch only applies while the configuration stays trusted |

Per-hook switches live in the local saved profile, not in the hooks file, so they never alter the trusted fingerprint: a configuration change re-binds trust, and stale switches are simply inert. The built-in global staged-commit safety hook has its own persistent switch: `codexpro hooks global list --json` and `codexpro hooks global set --staged-commit-safety on|off`.

Switch timing is deterministic: the saved switches are sampled once per hook sequence — when an event's hooks start running — and that snapshot governs every hook in the sequence. A toggle issued while a sequence is in flight takes effect for the next hook sequence, never mid-sequence; the trust re-check before each configured command is unchanged.

For noninteractive addition, use `--event before_tool --exec node --args-json '["scripts/check-policy.mjs"]' --timeout-ms 3000` (Bash quoting). Adding or editing hooks never grants trust. Review the executable and actual scripts independently: trust binds configuration bytes, not referenced script contents. Restoring old bytes after revocation does not automatically restore trust. To edit or remove individual entries, update the hook file and review it again before enabling.

### Settings > Hooks management view

The guided local settings editor lists every configured hook grouped by event (`session_start`, `before_tool`, `after_tool`, `task_end`). Each row states whether the hook is **configured** (present in the file), whether the configuration fingerprint is **trusted**, and whether the hook is currently **enabled**. A persistent on/off switch per hook writes `hookOverrides` — a per-hook boolean map stored in the workspace profile where `false` disables that individual hook — through `codexpro hooks project set-hook --root <root> --id <hookId> --off|--on`. Stable hook ids are `'h' + sha256(JSON.stringify([event, command, args])).slice(0, 16)`.

The view also displays the trusted configuration fingerprint, and keeps the copyable terminal commands for the local trust workflow in a collapsible block. Switches stay unavailable until the exact configuration is trusted locally: an untrusted configuration shows an explicit trust-required state with the copyable trust command, and a missing configuration shows an honest empty state. The user-global staged-commit safety hook has its own switch bound to the same setting as `codexpro hooks staged-commit enable|disable` via `codexpro hooks global set --staged-commit-safety on|off`. Toggling switches never grants, restores, or weakens fingerprint trust; it only enables or disables individual hooks of an already trusted configuration.

### Compatibility commands

The local trust commands remain available:

```bash
codexpro trust status --root /path/to/repo
codexpro trust hooks --root /path/to/repo
```

Opening a repository never executes hooks and never grants trust.

## User-global staged-commit safety hook

CodexPro Full also has one narrowly scoped user-global hook: the staged-commit safety gate used by this repository. It is **off by default** and can be enabled explicitly for one local CodexPro Full installation:

```bash
codexpro hooks staged-commit enable
codexpro hooks staged-commit status
```

When enabled, it runs before `git_commit` in every CodexPro Full workspace for that OS user, including workspaces added later. It invokes the packaged `scripts/check-staged-commit.mjs` with the selected workspace as `cwd`, so the checks are identical everywhere without copying scripts into repositories. It blocks commits with no staged changes, blocked/sensitive paths, oversized staged files, `git diff --cached --check` failures, or supported secret-looking additions. Any execution/settings failure blocks `git_commit` rather than bypassing the gate.

This setting does **not** trust, enable, or execute any other project hook. `.codexpro-hooks.json` files keep the separate fingerprint-based trust boundary below. If a trusted project hook points to the same staged-commit script, CodexPro Full de-duplicates it while the user-global gate is enabled. Disable only this global gate with `codexpro hooks staged-commit disable`; the Settings > Hooks management view in the local editor exposes the same setting as a switch and never enables any project hook.

## Hook file

```json
{
  "version": 1,
  "hooks": {
    "before_tool": [
      { "command": "node", "args": ["scripts/check-policy.mjs"], "timeoutMs": 3000 }
    ]
  }
}
```

Supported events are exactly `session_start`, `before_tool`, `after_tool`, and `task_end`.

`task_end` is emitted only at explicit CodexPro Full-owned boundaries such as Goal review and terminal handoff completion. Normal chat turns do not create synthetic task boundaries.

## Execution semantics

Hooks execute directly as an executable plus argv array with `shell=false`. CodexPro Full does not parse or interpolate a shell command string.

Hook stdin is bounded JSON containing only the event and small lifecycle metadata. The parent process environment is not inherited; only the minimal process-launch variables needed by the platform are passed. Credentials, prompts, source contents, and unrestricted environment values are excluded.

Hook execution has independent timeout and output limits. Oversized lifecycle input remains valid JSON with `truncated: true`. Interruption preserves the actual timeout/output reason even when output exists; termination requires a verified process start identity and remains best effort. The runner waits for direct-child exit or a bounded cleanup grace, records observed exit separately from unverified cleanup, and retains unresolved children in process-local quarantine. Subsequent hooks and new effect admission are refused while that child's exit is unverified. This is not arbitrary descendant containment or a durable crash-recovery guarantee. Trust is rechecked before every command. `before_tool` exit code `2` blocks before its handler; exit `0` allows; other completed project-hook failures normally warn. The enabled global staged-commit safety hook fails closed. Concurrent first calls share one session-start execution per workspace. After-hook errors cannot replace a completed tool outcome or cause a second lifecycle execution; failed and replayed tool outcomes do not emit successful `task_end`.

Workspace policy is evaluated before hooks and the same bound workspace is revalidated after asynchronous hook execution. A changed or unavailable policy snapshot refuses new mutation/execution admission without hot reload. Hooks cannot re-enable a tool or resource denied by global/profile configuration or `.codexpro-policy.json`. For Unrestricted absolute-path mutation and launch requests, lifecycle hooks use the governing source workspace, not an unrelated selection; cross-root move admission also revalidates the destination policy.

## Configuration

Optional environment settings:

- `CODEXPRO_TRUST_DIR` — out-of-repository trust directory.
- `CODEXPRO_HOOK_TIMEOUT_MS` — default hook timeout, bounded to 100–30,000 ms.
- `CODEXPRO_HOOK_MAX_OUTPUT_BYTES` — captured output ceiling, bounded to 1,024–1,000,000 bytes.

On POSIX systems CodexPro Full creates trust directories/files with same-user-oriented modes (`0700`/`0600`). On Windows the current user ACL remains the authoritative permission boundary.
