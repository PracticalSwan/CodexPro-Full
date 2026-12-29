# Frequently asked questions

[中文](FAQ_ZH.md) · [Getting started](GETTING_STARTED.md)

## Installation and updates

### Can my ChatGPT account use CodexPro Full?

You need custom MCP access in your account and workspace. Check [OpenAI's connection guide](https://developers.openai.com/plugins/deploy/connect-chatgpt). CodexPro Full does not unlock models or bypass limits.

### Which clients does CodexPro Full support?

ChatGPT (through the OpenAI Secure MCP Tunnel), Claude Desktop and ZCode (both through local stdio configuration). Grok and Gemini are future targets, not supported clients today.

### Which Node.js versions are supported, and how do I upgrade an old installation?

Node.js 22+ is required; Node.js 24 LTS is recommended. Upgrade Node before launching an old automatic updater. Follow [migration steps](GETTING_STARTED.md#nodejs-compatibility-migration).

### Why does a package update not change the running server?

The installed package, saved profile and running instance are separate. Compare `codexpro --version`, `codexpro status` and `server_config`. Stop the intended instance and manually start it when you want to apply the change.

### How do I uninstall or reinstall?

Use the [uninstall guide](GETTING_STARTED.md#uninstall-or-reinstall) to identify and stop the correct instance and remove the global package. Preserve profiles, trust and credentials unless deliberately removing them.

## Connections and workspaces

### Why can't ChatGPT connect?

Run `codexpro doctor` and `codexpro status`. Confirm the Tunnel ID, intended workspace, runtime key and tunnel-client availability. Keep CSP enabled. For HTTP-specific failures, see [transport troubleshooting](DOMAIN_SETUP.md#verify-and-troubleshoot).

### Can I reuse a connection or run several projects?

Yes. Reuse the saved profile and tunnel ID. A runtime can allow multiple specific roots; separate simultaneous instances require distinct ports and tunnel IDs. See [multi-project setup](docs/usage-workflows.md#multiple-projects).

### Why is a workspace or tool unavailable?

Reopen the intended workspace if its ID is stale. Check `server_config`, `tool_surface_diagnostics` and `effective_policy`. Add only necessary roots or capabilities in settings, and manually relaunch when required.

### What is the difference between access profiles and Bash or tool modes?

The `--access-profile` option selects native access at manual launch. Safe restricts configured roots; Full expands ordinary native file access within exact authorized project roots. In the corrective candidate, newly reviewed Unrestricted governs explicit absolute paths through their authorized scope root, so ordinary host operations need no directory registration and no workspace switch; a directory with its own workspace policy must be opened so that policy applies. Existing scoped preferences remain narrow until reviewed again. Numeric workspace ceilings apply in every profile; repository tool rules, mode restrictions and blocked globs are enforced in Safe and Full and are not applied under Unrestricted, where operator gates, protected paths and protected-operation checks remain. Denials name their origin. See [access modes](FEATURES.md#access-modes).

### Can I remember Full or Unrestricted for a workspace?

Use local `settings set --access-profile full` or `settings set --access-profile unrestricted` and review the selection. Plain `codexpro start` restores the saved preference; a start flag overrides it once. Press `o`, then **Settings → Manage projects and access**, to browse, add, remove, import and review independent project roots. Unrestricted requires no separate host-scope list and preserves the ordinary projects for Safe and Full. Legacy scoped Unrestricted preferences remain narrow until locally reviewed. The local editor also supports Bash/Git runtime and global preferences. Shared HTTP Settings cannot itself grant expanded access. See [workspace and profile setup](docs/usage-workflows.md). Install the qualified stable version from [GitHub Latest](https://github.com/PracticalSwan/CodexPro-Full/releases/latest). See [release history](CHANGELOG.md) for historical qualification failures.

### What happens when a tunnel disconnects?

The launcher may recover the tunnel-client without replacing the MCP server. Check `codexpro status` and `connection_diagnostics`. A lost response does not mean the original operation failed.

## Using the tools

### What if a tool call times out or the client disconnects?

Check the operation receipt, job/process status and actual file or remote state before retrying. See [long-running work and recovery](docs/usage-workflows.md#long-running-work-and-recovery).

### Why are previous Bash outputs not visible?

ChatGPT controls activity grouping and retention. Use `transcript: "full"` when detailed retained output is needed; do not rerun commands simply to recover output. See [Bash transcripts](docs/usage-workflows.md#bash-transcript-selection).

### Which Bash runs on Windows?

Auto mode prefers Git for Windows; WSL is explicit. Check `codexpro doctor` or `codexpro_self_test`. See the [configuration reference](FEATURES.md#configuration-reference) for executable overrides.

### Why does search still work without Ripgrep?

A bounded JavaScript search fallback supports literal and JavaScript regex queries. Some Ripgrep-specific patterns differ. See [file access and search](FEATURES.md#file-access-and-search).

### Why did a permitted image fail to appear?

Check workspace ID, policy, file format and size, and wait for writing to finish. The default is at most 2 MB; `max_bytes` can request up to 6 MB of raw image bytes, subject to client limits. Never bypass a legitimate denial. Metadata alone does not prove the image rendered.

### Can I import attachments or inspect large screenshots?

`import_file` accepts supported ChatGPT file references, not arbitrary URLs. `view_image` supports PNG, JPEG, GIF and WebP without resizing. See [structured project evidence](FEATURES.md#structured-project-evidence).

### Can it attach to a live Codex conversation?

No. Optional Codex session tools read local history; they do not control an active agent. A Bash session label is not a Codex conversation ID. See [optional capabilities](FEATURES.md#optional-capabilities).

### How do I stop, update or troubleshoot an interrupted handoff?

Stop the intended runtime with `codexpro stop`. For handoff state, see [handoff workflows](docs/usage-workflows.md#handoff-workflows). Do not blindly repeat external side effects.

## Safety and settings

### How do I prevent overlapping edits?

Use SHA-256 preconditions and separate worktrees for substantial parallel work. Review existing receipts before retrying. See [editing workflow](docs/usage-workflows.md#inspect-edit-and-verify).

### How do I manage hooks?

Open **Settings > Hooks** for local-terminal shortcuts. Creating or editing hooks does not grant trust. Review scripts before enabling them. See [trusted project hooks](docs/hooks.md).

### How do I turn on the script approval gate?

It is off by default. Enable it with the launch flag `--script-approval on`, the `CODEXPRO_SCRIPT_EXECUTION_APPROVAL` environment variable, `codexpro settings user-default --script-approval on`, or the launcher editor's Global-preferences checkbox; a saved default applies at the next manual launch. See [the script-execution gate](docs/usage-workflows.md#optional-script-execution-approval-gate).

### Where do I change limits like max read size or blocked paths?

Per project, in the workspace policy: press `o` in the launcher, open **Settings** and use the workspace policy editor (it writes `.codexpro-policy.json` and rolls a save back whenever the packaged validator rejects it). A policy can only tighten the running configuration — lower limits and blocked paths apply, broader values are ignored. See [workspace policy](docs/workspace-policy.md).

### Where are the environment-variable-only knobs documented?

The **Advanced environment reference** panel on the server `/setup` page lists every `CODEXPRO_*` knob with its live value, default and accepted range, plus copy-ready launch recipes. It is a reference only; environment values are set at launch, not through the web UI. See [the configuration reference](FEATURES.md#configuration-reference).

### Why does secret scanning block an edit?

It detects newly introduced or duplicated secret-like values without exposing them. Detection is heuristic; review staged changes before publication. See [Security](SECURITY.md#data-handling).

### Where are settings stored?

Normally under `~/.codexpro`, with profiles in `profiles/` and runtime records in `runtime/`. `CODEXPRO_HOME` overrides the location. Use `codexpro settings` to inspect settings without exposing credentials.

### Is this safe for production?

CodexPro Full is intended for trusted local development, not OS isolation or shared production authorization. Read [Security](SECURITY.md) before granting Full Bash or using public HTTP.
