# Architecture roadmap

## Direction

The foundation and consolidation plans are complete or dispositioned in [Plan index](PLAN_INDEX.md). The [v0.36.0 Public Adoption Baseline](../superpowers/plans/2026-12-07-public-adoption-baseline.md) (Plans 58–63) is released stable after source implementation, local and four-platform CI, signed artifact verification, operator-authorized installation and live Windows Full Tunnel qualification. [Implementation evidence](../superpowers/plans/2026-12-07-public-adoption-implementation-evidence.md) records verified behavior and non-blocking follow-up validation. [Plan 64](../superpowers/plans/2026-12-08-safety-hooks-maintenance.md) is released stable as v0.36.1 after cumulative safety/hook regression, artifact and live Windows qualification. Preserve the existing tool surface and architecture. Prioritize confirmed defects, security, measured performance and user feedback for maintenance. The current direction is the completed v0.38.x safety modernization (Batches 01–16 + PI-1..4, released through the v0.38 line) carried forward under the provider-independent platform strategy (D-044, below), with maintenance cycles closing confirmed defects — stable: v0.38.9 — not feature expansion. Preserve explicit Safe and Full configured-root access, locally reviewed native Unrestricted and narrow legacy migration. Retain policy/operation boundaries, independent capability gates, protected state and resource ceilings. No automatic authority elevation, new permission subsystem or release before exact-candidate qualification, authorized local installation and operator testing/approval.

The [safety and hook maintenance plan](../superpowers/plans/2026-12-08-safety-hooks-maintenance.md) extends the existing accident guard, effective policy, guarded file/cleanup checks and local hook lifecycle without expanding the MCP authorization surface. Keep unreleased maintenance separate from the installed stable baseline until required release gates pass. Cross-harness safety comparisons must be evidence-driven: port relevant verified behavior into the existing TypeScript classifier, policy and ownership seams, not platform-specific interpreters, hook trust or persistent cleanup infrastructure.

## Design constraints

- Extend existing modules, schemas and providers before adding public tools or persistent stores.
- Reuse context gathering, processes, jobs, batches, Goals, verification, operation receipts and the authenticated admin surface.
- Keep semantic reasoning in the MCP host; CodexPro supplies bounded evidence, policy and execution.
- Require explicit justification for new dependencies, capabilities or state machines.
- Preserve Windows, Linux and macOS compatibility; verify actual platform-specific behavior before advertising it.
- Keep optional Docker at verified Windows host-process scope. Goals remain host-only.
- Reconsider retired interactive approvals or MCP Tasks only with verified interoperable client support and a concrete benefit.

Model routing, account pooling, autonomous LLM loops, browser/remote-desktop control, generic network crawling, notebook execution, arbitrary unbounded dependency scans and automatic publication remain outside scope. Explicit ordinary dependency/build-file access within approved scope is part of the proposed v0.37.0 plan, not current shipped behavior.

## Provider-independent platform direction (2026-12-19, approved strategy)

CodexPro Full evolves from a primarily ChatGPT-oriented coding bridge into a provider-independent MCP server and local agent execution platform. Suggested positioning: "CodexPro Full is a secure, provider-independent MCP server and local agent execution platform that connects compatible AI applications and coding agents to authorized workspaces, development tools and system capabilities." ChatGPT and the OpenAI Secure MCP Tunnel remain supported clients and legacy compatibility surfaces, not the architectural center. The safety layer, independent local approval, access modes and resource ceilings stay authoritative regardless of the connected client; a client can never grant itself authority, replay another client's approval, or bypass the local operator approval path.

Verified protocol facts (2026-12-19 research, official specification only):

- Current MCP specification is 2026-07-28: stateless — no `initialize` handshake, no `Mcp-Session-Id`, no SSE resumability; protocol version rides per-request in `_meta`; a mandatory `server/discover` replaces discovery assumptions. The 2025-06-18 / 2025-11-25 lifecycle (initialize handshake, optional sessions) remains the interoperable baseline for deployed clients and SDK v1; the formal deprecation policy keeps 2025-era behavior supported for a long window.
- Streamable HTTP normative security: validate `Origin` (403 on invalid), bind loopback locally, authentication SHOULD; sessions MUST NOT be used as authentication; human-in-the-loop approval MAY live entirely outside the AI client — CodexPro's independent local approval satisfies the spec's intent. Tool annotations are untrusted hints; per-tool authorization must not rely on them.
- The codebase already uses the MCP TypeScript SDK v2 split packages (`@modelcontextprotocol/server` 2.4.0, `node` 2.1.2, `client` 2.0.0) behind the single compatibility seam `src/mcpCompat.ts`, with no OpenAI npm dependency.

Current coupling and seams (full inventory and persisted-state risk list in the [modernization plan](../superpowers/plans/2026-12-16-safety-modernization-v0380.md)):

- Already provider-generic: HTTP transport and session lifecycle (128-session capacity, per-session immutable policy snapshots, protocol-correct reconnect envelopes), auth/origin/host validation, all 101 tool handlers and their `structuredContent` contracts, policy/guard, diagnostics taxonomy, checkpoints/jobs/goals, redaction.
- OpenAI/ChatGPT-specific: `openai/*` tool `_meta` keys and the Apps SDK widget host bridge (`window.openai`); the OpenAI Secure MCP Tunnel path (external tunnel-client CLI contract, `tunnel_<32hex>` id format, lease/heartbeat supervision, runtime key file); `import_file`'s ChatGPT attachment contract; launcher defaults (`--tunnel openai` fallback) and naming/copy. The multi-provider tunnel paths (ngrok/cloudflare/tailscale/none) already exist as parallel launcher flows, so the seam is feasible without touching tool logic.
- Persisted-state contracts that must never change silently: saved profile fields (`tunnel`, `openaiTunnelId`), runtime records and tunnel lease files, `~/.codexpro/secrets/openai-runtime-key` and its env aliases, the `codexpro_token` URL parameter in saved connector URLs, the widget URI registry (legacy v8–v14 list), and documented env vars. Any rename requires a documented migration, never silent replacement.

Migration principles: standards-first and incremental; reuse `src/mcpCompat.ts` as the single protocol seam; no per-provider execution engines, tunnels, or duplicate permission/approval systems; provider-neutral naming keeps legacy aliases until a documented migration.

Batch sketch (COMPLETED — Batches 14–16 and PI-1..4 all landed and released through the v0.38 line; retained as the record of that work):

1. Provider-neutral tool metadata seam (one builder emitting generic `ui:*` alongside the `openai/*` aliases, capability-gated emission), provider-neutral naming/copy with legacy alias retention, and tunnel fallback default review.
2. Client-identity and multi-client authorization hardening (per-client token model evaluation, approval origin binding to client identity, cross-client approval-replay isolation) — building on the Batch 12 diagnostics work.
3. Transport conformance: deterministic MCP protocol conformance clients for stdio + Streamable HTTP against the 2025-11-25 baseline; evaluate 2026-07-28 stateless alignment (SDK v2 already present) before advertising any spec-version support.
4. Client qualification matrix: protocol-level → real-client → end-to-end qualification with each step's evidence separated. Revised operator scope (2026-12-19): qualify **ZCode, Claude Desktop and ChatGPT**; Grok and Gemini are future targets; Cursor, Windsurf and VS Code/Copilot are removed from scope (Claude Code vendor research retained as session history). Verified classifications: Claude Desktop supports local config-file servers (`claude_desktop_config.json`, `.mcpb` extensions) and remote connectors (port 443 from Anthropic cloud; OAuth/API key/none); ZCode supports local stdio servers via `~/.zcode/cli/config.json` `mcp.servers.codexpro`. Installing or authenticating third-party clients requires separate operator authorization; no unverified compatibility claims.

See [Decisions](DECISIONS.md) (D-044) for the decision record and [Context map](CONTEXT_MAP.md) for implementation seams.
