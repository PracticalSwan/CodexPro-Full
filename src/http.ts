#!/usr/bin/env node
import { createHash, randomUUID } from "node:crypto";
import { timingSafeEqual } from "node:crypto";
import { SettingsConflictError } from "../scripts/settings-storage.mjs";
import { spawnShutdownWatchdog } from "../scripts/shutdown-watchdog.mjs";
import path from "node:path";
import express, { type NextFunction, type Request, type Response } from "express";
import { z } from "zod";
import { createHttpTransportCompat, isInitializeRequestCompat } from "./mcpCompat.js";
import type { NodeStreamableHTTPServerTransport } from "@modelcontextprotocol/node";
import { expandHome, loadConfig, type CodexProConfig } from "./config.js";
import { CODEXPRO_PACKAGE_NAME, CODEXPRO_VERSION } from "./packageIdentity.js";
import { buildIdentity } from "./buildIdentity.js";
import { assertNoPackageUpdate } from "./updateGuard.js";
import {
  profilePathForRoot,
  readRuntimeConnection,
  readWorkspaceProfile,
  sanitizeWorkspaceProfile,
  saveWorkspaceProfile,
  type ConnectorMode,
  type TunnelMode,
  type WorkspaceProfile
} from "./profileStore.js";
import { redactSensitiveText, redactStructured } from "./redact.js";
import { startApprovalExpirySweep } from "./approvalOps.js";
import { createCodexProServer, registeredToolNames, toolNamesForMode, wireToolCancellation } from "./server.js";
import { CodexProRuntimeState } from "./runtimeState.js";
import { TelemetryRegistry } from "./telemetry.js";
import { HttpRateWindow } from "./httpRateLimit.js";
import { ActivityStore } from "./activity/store.js";
import { ActivityRegistry } from "./activity/registry.js";
import { JobStore } from "./jobs/store.js";
import { diagnosticsSnapshot } from "./diagnosticsOps.js";
import { redactConfigPaths } from "./pathLabels.js";
import { processStartIdentity, warmSelfStartIdentityInBackground } from "./processIdentity.js";
import { WorkspaceManager, WorkspaceRegistry } from "./guard.js";
import { WorkspacePolicyRegistry, toolRulesForPolicy, type PolicySnapshotStatus } from "./policyOps.js";
import { evaluatePolicyRules } from "./policyRules.js";
import { resolveAnalysisProviders } from "./analysis/providers.js";
import { explainCapabilities, type CapabilityExplanationInput } from "./capabilityExplain.js";
import { envReferenceRows } from "./envReference.js";

const runningGeneration = /^[a-f0-9]{32,64}$/.test(process.env.CODEXPRO_RUNTIME_GENERATION_ID ?? "") ? process.env.CODEXPRO_RUNTIME_GENERATION_ID : undefined;
function ownsRuntimeRecord(runtime: { runtimePid?: number | null; runtimeGenerationId?: string }): boolean {
  return Boolean(runningGeneration && runtime.runtimePid === process.pid && runtime.runtimeGenerationId === runningGeneration);
}

function escapeHtml(value: unknown): string {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function shellQuote(value: string): string {
  if (process.platform === "win32") return "'" + value.replaceAll("'", "''") + "'";
  return `'${value.replaceAll("'", "'\\''")}'`;
}

function copyCommand(title: string, description: string, command: string, displayCommand = command, copyKind = ""): string {
  const copyAttrs = copyKind
    ? `data-copy-kind="${escapeHtml(copyKind)}" data-copy-base="${escapeHtml(command)}"`
    : `data-copy="${escapeHtml(command)}"`;
  return `<div class="control">
    <div>
      <strong>${escapeHtml(title)}</strong>
      <p>${escapeHtml(description)}</p>
      <code>${escapeHtml(displayCommand)}</code>
    </div>
    <button type="button" class="copy-mini" ${copyAttrs}>Copy</button>
  </div>`;
}

const TUNNELS = ["openai", "ngrok", "cloudflare", "cloudflare-named", "tailscale", "none"] as const;
const MODES = ["agent", "handoff", "pro"] as const;
const BASH_MODES = ["safe", "off", "full"] as const;
const BASH_TRANSCRIPTS = ["auto", "compact", "full"] as const;
const CODEX_SESSIONS = ["off", "metadata", "read"] as const;
const WRITE_MODES = ["workspace", "handoff", "off"] as const;
const TOOL_MODES = ["standard", "minimal", "full"] as const;

const textField = (max: number) =>
  z.preprocess((value) => (typeof value === "string" ? value.trim() : value), z.string().max(max).optional());
const argsField = z.preprocess((value) => {
  if (Array.isArray(value)) return value;
  if (typeof value !== "string") return value;
  const trimmed = value.trim();
  if (!trimmed) return [];
  try {
    const parsed = JSON.parse(trimmed);
    if (Array.isArray(parsed)) return parsed;
  } catch {
    // Fall through to simple whitespace-delimited arguments.
  }
  return trimmed.split(/\s+/);
}, z.array(z.string().max(4096)).max(32).optional());

const AdminProfilePatch = z.object({
  tunnel: z.enum(TUNNELS).optional(),
  hostname: textField(253),
  port: z.coerce.number().int().min(1).max(65535).optional(),
  mode: z.enum(MODES).optional(),
  bash: z.enum(BASH_MODES).optional(),
  bashTranscript: z.enum(BASH_TRANSCRIPTS).optional(),
  codexSessions: z.enum(CODEX_SESSIONS).optional(),
  codexDir: textField(4096),
  bashSession: textField(64).refine(
    (value) => !value || /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(value),
    "bashSession must be 1-64 characters using letters, numbers, dot, underscore, or dash, and must start with a letter or number."
  ),
  requireBashSession: z.boolean().optional(),
  write: z.enum(WRITE_MODES).optional(),
  toolMode: z.enum(TOOL_MODES).optional(),
  toolCards: z.boolean().optional(),
  widgetDomain: textField(2048),
  analysisEnabled: z.boolean().optional(),
  artifactExportEnabled: z.boolean().optional(),
  localServiceProbeEnabled: z.boolean().optional(),
  goalsEnabled: z.boolean().optional(),
  codeGraphEnabled: z.boolean().optional(),
  codeGraphExecutable: textField(4096),
  codeGraphArgs: argsField,
  lspEnabled: z.boolean().optional(),
  lspExecutable: textField(4096),
  lspArgs: argsField,
  allowGitPush: z.boolean().optional(),
  inheritEnv: z.boolean().optional(),
  connectionTest: z.boolean().optional(),
  tunnelName: textField(128),
  ngrokConfig: textField(4096),
  openaiTunnelId: textField(64),
  tunnelClient: textField(4096),
  cloudflareConfig: textField(4096),
  cloudflareTokenFile: textField(4096),
  noInstallCloudflared: z.boolean().optional()
}).strict();

type AdminProfilePatch = z.infer<typeof AdminProfilePatch>;

interface ProfileFormValues {
  port: string;
  mode: ConnectorMode;
  tunnel: TunnelMode;
  hostname: string;
  tunnelName: string;
  ngrokConfig: string;
  openaiTunnelId: string;
  tunnelClient: string;
  cloudflareConfig: string;
  cloudflareTokenFile: string;
  bash: "off" | "safe" | "full";
  bashTranscript: "auto" | "compact" | "full";
  codexSessions: "off" | "metadata" | "read";
  codexDir: string;
  bashSession: string;
  requireBashSession: boolean;
  write: "off" | "handoff" | "workspace";
  toolMode: "minimal" | "standard" | "full";
  toolCards: boolean;
  widgetDomain: string;
  analysisEnabled: boolean;
  artifactExportEnabled: boolean;
  localServiceProbeEnabled: boolean;
  goalsEnabled: boolean;
  codeGraphEnabled: boolean;
  codeGraphExecutable: string;
  codeGraphArgs: string[];
  lspEnabled: boolean;
  lspExecutable: string;
  lspArgs: string[];
  allowGitPush: boolean;
  inheritEnv: boolean;
  connectionTest: boolean;
  noInstallCloudflared: boolean;
}

function oneOf<T extends readonly string[]>(value: unknown, values: T, fallback: T[number]): T[number] {
  return typeof value === "string" && values.includes(value) ? value : fallback;
}

function runtimeTunnelFallback(): TunnelMode {
  if (process.env.CODEXPRO_TUNNEL && TUNNELS.includes(process.env.CODEXPRO_TUNNEL as TunnelMode)) {
    return process.env.CODEXPRO_TUNNEL as TunnelMode;
  }
  return process.env.CODEXPRO_TUNNEL_MODE === "0" ? "none" : "openai";
}

function normalizePublicHostname(value: string | undefined): string {
  const raw = value?.trim().replace(/\/+$/, "") ?? "";
  if (!raw) return "";
  const url = new URL(raw.includes("://") ? raw : `https://${raw}`);
  if (url.protocol !== "https:") throw new Error("hostname must use https when a scheme is provided.");
  if (url.search || url.hash) throw new Error("hostname must not include query strings or fragments.");
  if (url.pathname !== "/" && url.pathname !== "/mcp") throw new Error("hostname must be a host, URL root, or /mcp URL.");
  return url.host;
}

function normalizeWidgetDomain(value: string | undefined): string {
  const raw = value?.trim() ?? "";
  if (!raw) return "";
  const url = new URL(raw);
  if (url.protocol !== "https:") throw new Error("widgetDomain must use https.");
  if (url.pathname !== "/" || url.search || url.hash) {
    throw new Error("widgetDomain must be an origin only, for example https://widgets.example.com.");
  }
  return url.origin;
}

function effectiveWriteMode(mode: ConnectorMode, write: ProfileFormValues["write"]): ProfileFormValues["write"] {
  if (mode === "agent") return write;
  return write === "off" ? "off" : "handoff";
}

function normalizeProfilePath(root: string, value: string | undefined): string {
  const raw = value?.trim() ?? "";
  if (!raw) return "";
  const expanded = expandHome(raw);
  return path.isAbsolute(expanded) || path.win32.isAbsolute(expanded)
    ? path.resolve(expanded)
    : path.resolve(root, expanded);
}

function profileValues(config: CodexProConfig, profile = readWorkspaceProfile(config.defaultRoot)): ProfileFormValues {
  const hostname =
    profile.hostname ??
    process.env.CODEXPRO_PUBLIC_HOSTNAME ??
    process.env.CODEXPRO_HOSTNAME ??
    process.env.NGROK_DOMAIN ??
    "";
  const mode = oneOf(profile.mode ?? process.env.CODEXPRO_MODE, MODES, "agent");
  const write = effectiveWriteMode(mode, oneOf(profile.write ?? config.writeMode, WRITE_MODES, config.writeMode));
  const savedBashDefault = profile.accessProfile === "full" || profile.accessProfile === "unrestricted" ? "full" : profile.accessProfile === "safe" || config.accessProfile === "full" || config.accessProfile === "unrestricted" ? "safe" : config.bashMode;
  const savedBash = oneOf(profile.bash ?? savedBashDefault, BASH_MODES, savedBashDefault);
  return {
    port: String(profile.port ?? config.port),
    mode,
    tunnel: oneOf(profile.tunnel, TUNNELS, runtimeTunnelFallback()),
    hostname: String(hostname),
    tunnelName: String(profile.tunnelName ?? ""),
    ngrokConfig: String(profile.tunnel === "openai" ? profile.ngrokFallbackConfig ?? "" : profile.ngrokConfig ?? ""),
    openaiTunnelId: String(profile.openaiTunnelId ?? process.env.CONTROL_PLANE_TUNNEL_ID ?? ""),
    tunnelClient: String(profile.tunnelClient ?? process.env.TUNNEL_CLIENT_BIN ?? ""),
    cloudflareConfig: String(profile.cloudflareConfig ?? ""),
    cloudflareTokenFile: String(profile.cloudflareTokenFile ?? ""),
    bash: profile.accessProfile === "safe" && savedBash === "full" ? "safe" : savedBash,
    bashTranscript: oneOf(profile.bashTranscript ?? config.bashTranscript, BASH_TRANSCRIPTS, config.bashTranscript),
    codexSessions: oneOf(profile.codexSessions ?? config.codexSessions, CODEX_SESSIONS, config.codexSessions),
    codexDir: String(profile.codexDir ?? config.codexDir),
    bashSession: String(profile.bashSession ?? config.bashSessionId ?? ""),
    requireBashSession: Boolean(profile.requireBashSession ?? config.requireBashSession),
    write,
    toolMode: oneOf(profile.toolMode ?? config.toolMode, TOOL_MODES, config.toolMode),
    toolCards: Boolean(profile.toolCards ?? config.toolCards),
    widgetDomain: String(profile.widgetDomain ?? config.widgetDomain),
    analysisEnabled: Boolean(profile.analysisEnabled ?? config.analysisEnabled),
    artifactExportEnabled: Boolean(profile.artifactExportEnabled ?? config.artifactExportEnabled),
    localServiceProbeEnabled: Boolean(profile.localServiceProbeEnabled ?? config.localServiceProbeEnabled),
    goalsEnabled: Boolean(profile.goalsEnabled ?? config.goalsEnabled),
    codeGraphEnabled: Boolean(profile.codeGraphEnabled ?? config.codeGraphEnabled),
    codeGraphExecutable: String(profile.codeGraphExecutable ?? config.codeGraphExecutable ?? ""),
    codeGraphArgs: Array.isArray(profile.codeGraphArgs) ? profile.codeGraphArgs : config.codeGraphArgs,
    lspEnabled: Boolean(profile.lspEnabled ?? config.lspEnabled),
    lspExecutable: String(profile.lspExecutable ?? config.lspExecutable ?? ""),
    lspArgs: Array.isArray(profile.lspArgs) ? profile.lspArgs : config.lspArgs,
    allowGitPush: Boolean(profile.allowGitPush ?? config.allowGitPush),
    inheritEnv: Boolean(profile.inheritEnv ?? config.inheritEnv),
    connectionTest: Boolean(profile.connectionTest ?? config.connectionTest),
    noInstallCloudflared: Boolean(profile.noInstallCloudflared)
  };
}

const OPTION_LABELS: Record<string, string> = {
  openai: "OpenAI Secure MCP Tunnel",
  cloudflare: "Cloudflare quick tunnel",
  ngrok: "ngrok stable URL",
  "cloudflare-named": "Cloudflare named tunnel",
  tailscale: "Tailscale Funnel",
  none: "Local only",
  agent: "Agent",
  handoff: "Handoff",
  pro: "Pro bundle",
  safe: "Safe",
  off: "Off",
  full: "Full",
  "legacy-full": "Legacy Full Bash",
  unrestricted: "Unrestricted",
  compact: "Compact",
  metadata: "Metadata",
  read: "Read",
  workspace: "Workspace",
  minimal: "Minimal",
  standard: "Standard",
  bounded: "Bounded",
  observe: "Unlimited (observe only)"
};

function optionLabel(value: string): string {
  return OPTION_LABELS[value] ?? value;
}

function selectOptions(values: readonly string[], current: string): string {
  return values
    .map((value) => `<option value="${escapeHtml(value)}"${value === current ? " selected" : ""}>${escapeHtml(optionLabel(value))}</option>`)
    .join("");
}

function serverUrlDisplay(endpoint: string | undefined, authEnabled: boolean): string {
  if (!endpoint) return "";
  const safeEndpoint = redactSensitiveText(endpoint);
  if (!authEnabled) return safeEndpoint;
  const glue = safeEndpoint.includes("?") ? "&" : "?";
  return `${safeEndpoint}${glue}codexpro_token=<redacted>`;
}

function currentTunnelMessage(tunnel: TunnelMode, endpoint: string): string {
  if (endpoint) {
    if (tunnel === "openai") return "OpenAI Secure MCP Tunnel is active. ChatGPT connects by Tunnel ID; no public inbound MCP URL is exposed.";
    if (tunnel === "cloudflare") return "Cloudflare generated this URL for the current run. Quick tunnel URLs change after restart.";
    if (tunnel === "ngrok") return "ngrok is using the saved public hostname for this run.";
    if (tunnel === "cloudflare-named") return "Cloudflare named tunnel is using the saved public hostname for this run.";
    if (tunnel === "tailscale") return "Tailscale Funnel is using the saved ts.net hostname for this run.";
    return "Local-only endpoint for clients that can reach this machine.";
  }
  if (tunnel === "openai") return "Set an OpenAI tunnel ID and CONTROL_PLANE_API_KEY, then start CodexPro Full and choose Connection: Tunnel in ChatGPT.";
  if (tunnel === "cloudflare") return "Cloudflare quick tunnels print a generated URL after the tunnel opens.";
  if (tunnel === "ngrok") return "Enter your reserved ngrok domain, or set NGROK_DOMAIN before starting CodexPro Full.";
  if (tunnel === "cloudflare-named") return "Enter the Cloudflare hostname routed to your named tunnel.";
  if (tunnel === "tailscale") return "Enter the Tailscale Funnel hostname for this device, for example machine.tailnet.ts.net.";
  return "No public tunnel is saved; local MCP clients can use the local URL.";
}

function profileForm(config: CodexProConfig, currentConfig = config): { settings: string; connection: string } {
  const profile = readWorkspaceProfile(config.defaultRoot);
  const values = profileValues(config, profile);
  const activeProfile = currentConfig.accessProfile ?? (currentConfig.bashMode === "full" ? "legacy-full" : "safe");
  const savedAccessProfile = profile.accessProfile ?? (values.bash === "full" ? "legacy-full" : "safe");
  // The status page can be reached through a tunnel. Do not grant access
  // authority based on an apparent loopback address or browser origin.
  const localRoot = process.platform === "win32" ? "'" + config.defaultRoot.replaceAll("'", "''") + "'" : shellQuote(config.defaultRoot);
  const localRootFlag = " --root " + localRoot;
  const localProfileCommand = (name: string) => "codexpro settings set --access-profile " + name + localRootFlag;
  const savedScopeRoots = [config.defaultRoot, ...(profile.allowedRoots ?? [])];
  const rootList = (roots: string[]) => `<ul class="roots">${roots.map(root => `<li>${escapeHtml(root)}</li>`).join("")}</ul>`;
  const runtime = readRuntimeConnection(config.defaultRoot);
  const profilePath = profile.profilePath ?? profilePathForRoot(config.defaultRoot);
  const savedLabel = profile.profilePath ? "saved" : "not saved yet";
  const runtimeEndpoint = ownsRuntimeRecord(runtime) && runtime.transportState === "ready" && typeof runtime.endpoint === "string" ? runtime.endpoint : "";
  const runtimeTunnel = oneOf(runtime.tunnel ?? values.tunnel, TUNNELS, values.tunnel);
  const runtimeIsOpenAi = runtimeTunnel === "openai" && /^tunnel_[0-9a-f]{32}$/.test(runtimeEndpoint);
  const runtimeUrl = runtimeIsOpenAi ? runtimeEndpoint : serverUrlDisplay(runtimeEndpoint, Boolean(config.authToken));
  const savedEndpoint = values.tunnel === "openai"
    ? values.openaiTunnelId
    : values.hostname ? `https://${values.hostname}/mcp` : "";
  const savedUrl = values.tunnel === "openai" ? savedEndpoint : serverUrlDisplay(savedEndpoint, Boolean(config.authToken));
  const runtimeLabel = runtimeIsOpenAi ? "Current Tunnel ID" : "Current Server URL";
  const savedLabelText = values.tunnel === "openai" ? "Saved Tunnel ID" : "Saved Server URL preview";
  const runtimeCopyAttrs = runtimeIsOpenAi
    ? `data-copy="${escapeHtml(runtimeEndpoint)}"`
    : `data-copy-kind="server-url" data-copy-base="${escapeHtml(redactSensitiveText(runtimeEndpoint))}"`;
  const savedCopyAttrs = values.tunnel === "openai"
    ? `data-copy="${escapeHtml(savedEndpoint)}"`
    : `data-copy-kind="server-url" data-copy-base="${escapeHtml(redactSensitiveText(savedEndpoint))}"`;
  const ngrokHostname = process.env.NGROK_DOMAIN ?? (values.tunnel === "ngrok" ? values.hostname : profile.ngrokFallbackHostname ?? "");
  const cloudflareHostname =
    process.env.CODEXPRO_PUBLIC_HOSTNAME ??
    process.env.CODEXPRO_HOSTNAME ??
    (values.tunnel === "cloudflare-named" ? values.hostname : "");
  const currentUrlBlock = runtimeUrl
    ? `<div class="current-url">
        <div>
          <span>${escapeHtml(runtimeLabel)}</span>
          <code>${escapeHtml(runtimeUrl)}</code>
          <p>${escapeHtml(runtime.tunnel || runtimeIsOpenAi ? currentTunnelMessage(runtimeIsOpenAi ? "openai" : runtimeTunnel, runtimeEndpoint) : "Current MCP endpoint reported by the launcher.")}</p>
        </div>
        <button type="button" class="copy-mini" ${runtimeCopyAttrs}>Copy</button>
      </div>`
    : `<div class="current-url idle">
        <div>
          <span>${savedUrl ? escapeHtml(savedLabelText) : "Connection not verified"}</span>
          <code>${savedUrl ? escapeHtml(savedUrl) : "No ready public endpoint for this run"}</code>
          <p>${escapeHtml(savedUrl ? "Saved at page load; not a confirmed active connection. Changes apply at the next manual launch." : currentTunnelMessage(values.tunnel, ""))}</p>
        </div>
        ${savedEndpoint ? `<button type="button" class="copy-mini" ${savedCopyAttrs}>Copy</button>` : ""}
      </div>`;
  return { connection: currentUrlBlock, settings: `<section class="panel profile-panel" id="profile" data-view="profile">
      <div class="section-head">
        <div>
          <h2>Settings</h2>
          <p>Connection profile for the next manual launch. The running server is not changed.</p>
        </div>
        <div class="actions profile-heading-actions"><span class="pill ${profile.profilePath ? "" : "neutral"}" data-profile-badge>${escapeHtml(savedLabel)}</span><button type="button" class="resource-link" data-refresh-profile>Refresh saved settings</button></div>
      </div>
      <div class="settings-filter">
        <input type="search" data-settings-query aria-label="Search settings" placeholder="Find a setting…">
        <p data-settings-results role="status" aria-live="polite"></p>
      </div>
      <form class="profile-form" data-profile-form data-profile-revision="${profileRevision(profile)}" data-profile-exists="${profile.profilePath ? "true" : "false"}">
        <fieldset class="profile-group" data-access-profile-choices>
          <legend>Access profile</legend>
          <div class="access-review">
            <strong>Workspace projects and access</strong>
            <p>Add independent absolute folder roots on any accessible drive. Review saved project roots and import launch-only roots in the local operator editor.</p>
            <a class="action-link" data-local-settings-link hidden target="_blank" rel="noopener noreferrer">Manage projects and access</a>
            <p data-local-settings-hint>Press o in your local launcher to enable the independently authenticated editor.</p>
          </div>
          <div class="status">
            <div class="row"><span class="label">Current access profile</span><strong>${escapeHtml(optionLabel(activeProfile))}</strong></div>
            <div class="row"><span class="label">Saved next-launch access profile</span><strong>${escapeHtml(optionLabel(savedAccessProfile))}</strong></div>
            <div class="row"><span class="label">Running directory roots</span>${rootList(config.allowedRoots)}</div>
            <div class="row"><span class="label">Saved next-launch roots</span>${savedAccessProfile === "unrestricted" ? (profile.unrestrictedHostAccess === true ? "<strong>All accessible mounted filesystem roots</strong>" : "<strong>Legacy scoped access — review locally to enable native filesystem access</strong>") : rootList(savedScopeRoots)}</div>
          </div>
          ${savedAccessProfile === "legacy-full" ? `<p class="note">Legacy Full Bash is not the explicit Full access profile. Select Full in the local editor to preserve expanded native project access on future manual starts.</p>` : activeProfile !== savedAccessProfile ? `<p class="note">The saved profile differs from the running profile. Apply it on your next manual start.</p>` : ""}
          <div class="access-editor" data-access-editor data-root="${escapeHtml(config.defaultRoot)}" data-platform="${process.platform}" data-full-roots="${escapeHtml(JSON.stringify(profile.allowedRoots ?? []))}" data-saved-profile="${escapeHtml(savedAccessProfile)}">
            <label for="access-choice">Select next-launch profile</label>
            <select id="access-choice" data-access-choice>
              <option value="" disabled${savedAccessProfile === "legacy-full" ? " selected" : ""}>Choose access profile</option>
              ${selectOptions(["safe", "full", "unrestricted"], savedAccessProfile)}
            </select>
            <p data-access-description class="field-help"></p>
            <div data-scope-editor hidden>
              <label for="scope-paths" data-scope-label>Additional directories</label>
              <textarea id="scope-paths" data-scope-paths rows="3" spellcheck="false" aria-describedby="scope-help" placeholder="One absolute directory per line"></textarea>
              <p id="scope-help">Add or remove one directory per line. The local review resolves canonical paths and validates the scope before saving.</p>
            </div>
            <div class="review-actions">
              <button type="button" class="primary" data-prepare-access>Prepare local review</button>
              <button type="button" class="resource-link" data-reset-access>Reset selection</button>
            </div>
            <div data-access-review hidden class="access-review">
              <strong>Local approval required</strong>
              <p>Run this exact command in ${process.platform === "win32" ? "PowerShell" : "your shell"}, review the canonical selection, then use Refresh saved settings. Preparing a review does not save or activate access.</p>
              <code data-access-command></code>
              <button type="button" class="copy-mini" data-copy-access>Copy review command</button>
            </div>
            <p data-access-feedback role="status" aria-live="polite"></p>
          </div>
          <div class="controls">
            <details class="access-fallback"><summary>Terminal alternatives</summary><div class="controls">
            ${copyCommand("Safe", "Restricted native workspace access.", localProfileCommand("safe"))}
            ${copyCommand("Full", "Expanded native access within explicitly configured project roots.", localProfileCommand("full"))}
            ${copyCommand("Unrestricted", "Native access to accessible mounted filesystem roots after local review. Protected paths, workspace numeric ceilings and operation safeguards remain enforced; repository tool rules and blocked globs do not bind this profile.", localProfileCommand("unrestricted"))}
            ${copyCommand("Review access locally", "Choose an access profile and manage ordinary project roots in the guided terminal settings.", "codexpro settings access" + localRootFlag)}
            ${copyCommand("Inspect saved settings", "Show the current saved workspace preference and scopes without changing them.", "codexpro settings show" + localRootFlag)}
            </div></details>
          </div>
        </fieldset>
        <fieldset class="profile-group">
          <legend>Connection and access</legend>
          <div class="form-grid">
            <label><span>Tunnel</span><select name="tunnel" data-tunnel-select data-ngrok-hostname="${escapeHtml(ngrokHostname)}" data-cloudflare-hostname="${escapeHtml(cloudflareHostname)}">${selectOptions(TUNNELS, values.tunnel)}</select></label>
            <label><span>Port</span><input name="port" type="number" min="1" max="65535" value="${escapeHtml(values.port)}"></label>
            <label data-tunnel-field="openai"><span>OpenAI tunnel ID</span><input name="openaiTunnelId" value="${escapeHtml(values.openaiTunnelId)}" placeholder="tunnel_..."></label>
            <label data-tunnel-field="ngrok cloudflare-named tailscale"><span>Public hostname</span><input name="hostname" value="${escapeHtml(values.hostname)}" data-hostname-input data-autofilled="0"></label>
            <label><span>Mode</span><select name="mode">${selectOptions(MODES, values.mode)}</select></label>
          </div>
          <p class="field-help" data-hostname-help>${escapeHtml(currentTunnelMessage(values.tunnel, runtimeEndpoint))}</p>
          <div class="form-grid">
            <label><span>Write mode</span><select name="write">${selectOptions(WRITE_MODES, values.write)}</select></label>
            <label><span>Tool mode</span><select name="toolMode">${selectOptions(TOOL_MODES, values.toolMode)}</select></label>
            <label><span>Bash</span><select name="bash">${selectOptions(BASH_MODES, values.bash).replace(savedAccessProfile === "safe" ? 'value="full"' : "never-match", 'value="full" disabled')}</select><small class="field-help">Full Bash requires a locally reviewed expanded profile.</small></label>
            <label><span>Codex sessions</span><select name="codexSessions">${selectOptions(CODEX_SESSIONS, values.codexSessions)}</select></label>
          </div>
        </fieldset>
        <fieldset class="profile-group">
          <legend>Optional features</legend>
          <p>Saved preferences for the next launch. See Status for effective availability and prerequisites.</p>
          <div class="feature-grid">
            <label class="check-row"><input name="toolCards" type="checkbox" value="true"${values.toolCards ? " checked" : ""}><span>Tool cards</span></label>
          <label class="check-row"><input name="analysisEnabled" type="checkbox" value="true"${values.analysisEnabled ? " checked" : ""}><span>Built-in repository analysis</span></label>
          <label class="check-row"><input name="artifactExportEnabled" type="checkbox" value="true"${values.artifactExportEnabled ? " checked" : ""}><span>Artifact export</span></label>
          <label class="check-row"><input name="localServiceProbeEnabled" type="checkbox" value="true"${values.localServiceProbeEnabled ? " checked" : ""}><span>Local service probe <small>Full mode, loopback HTTP GET/HEAD only</small></span></label>
          <label class="check-row"><input name="goalsEnabled" type="checkbox" value="true"${values.goalsEnabled ? " checked" : ""}><span>Durable Goals</span></label>
          <label class="check-row"><input name="codeGraphEnabled" type="checkbox" value="true"${values.codeGraphEnabled ? " checked" : ""}><span>CodeGraph</span></label>
          <label class="check-row"><input name="lspEnabled" type="checkbox" value="true"${values.lspEnabled ? " checked" : ""}><span>LSP provider</span></label>
          </div>
        </fieldset>
        <details class="profile-group settings-advanced" data-settings-advanced>
          <summary>Advanced settings <small>Provider configuration and elevated permissions</small></summary>
          <div data-tunnel-field="openai cloudflare cloudflare-named ngrok">
          <h3>Connection provider</h3>
            <div class="form-grid">
              <label data-tunnel-field="openai"><span>OpenAI tunnel-client</span><input name="tunnelClient" value="${escapeHtml(values.tunnelClient)}" placeholder="tunnel-client"></label>
              <label data-tunnel-field="cloudflare-named"><span>Cloudflare tunnel name</span><input name="tunnelName" value="${escapeHtml(values.tunnelName)}"></label>
              <label data-tunnel-field="ngrok"><span>ngrok config file</span><input name="ngrokConfig" value="${escapeHtml(values.ngrokConfig)}"></label>
              <label data-tunnel-field="cloudflare-named"><span>Cloudflare config file</span><input name="cloudflareConfig" value="${escapeHtml(values.cloudflareConfig)}"></label>
              <label data-tunnel-field="cloudflare-named"><span>Cloudflare token file</span><input name="cloudflareTokenFile" value="${escapeHtml(values.cloudflareTokenFile)}"></label>
            </div>
            <label class="check-row" data-tunnel-field="cloudflare cloudflare-named"><input name="noInstallCloudflared" type="checkbox" value="true"${values.noInstallCloudflared ? " checked" : ""}><span>Do not auto-install cloudflared</span></label>
          </div>
          <h3>Runtime and session options</h3>
            <div class="form-grid">
              <label><span>Bash transcript</span><select name="bashTranscript">${selectOptions(BASH_TRANSCRIPTS, values.bashTranscript)}</select></label>
              <label><span>Codex directory</span><input name="codexDir" value="${escapeHtml(values.codexDir)}"></label>
              <label><span>Bash session</span><input name="bashSession" value="${escapeHtml(values.bashSession)}"></label>
              <label><span>Widget origin</span><input name="widgetDomain" value="${escapeHtml(values.widgetDomain)}"></label>
            </div>
            <label class="check-row"><input name="requireBashSession" type="checkbox" value="true"${values.requireBashSession ? " checked" : ""}><span>Require matching bash session id</span></label>
          <h3>Code intelligence providers</h3>
            <div class="form-grid">
              <label><span>CodeGraph executable</span><input name="codeGraphExecutable" value="${escapeHtml(values.codeGraphExecutable)}" placeholder="codegraph"></label>
              <label><span>CodeGraph args</span><input name="codeGraphArgs" value="${escapeHtml(JSON.stringify(values.codeGraphArgs))}" placeholder="[]"></label>
              <label><span>LSP executable</span><input name="lspExecutable" value="${escapeHtml(values.lspExecutable)}"></label>
              <label><span>LSP args</span><input name="lspArgs" value="${escapeHtml(JSON.stringify(values.lspArgs))}" placeholder="[]"></label>
            </div>
          <h3>Elevated permissions and testing</h3>
            <label class="check-row"><input name="allowGitPush" type="checkbox" value="true"${values.allowGitPush ? " checked" : ""}><span>Allow guarded Git push</span></label>
            <label class="check-row"><input name="inheritEnv" type="checkbox" value="true"${values.inheritEnv ? " checked" : ""}><span>Allow Bash subprocesses to inherit the full parent environment</span></label>
            <label class="check-row"><input name="connectionTest" type="checkbox" value="true"${values.connectionTest ? " checked" : ""}><span>Enable connection-test mode</span></label>
        </details>
        <div class="save-bar">
          <div class="save-explainer">
            <strong data-profile-dirty>No unsaved changes</strong>
            <span>Changes take effect the next time you manually start CodexPro Full.</span>
          </div>
          <div class="actions">
            <button type="button" class="resource-link" data-profile-reset>Discard edits</button>
            <button type="submit" class="primary" data-save-profile>Save changes for next start</button>
          </div>
        </div>
        <p class="note" data-profile-status role="status" aria-live="polite" tabindex="-1">Credentials stay hidden. Nothing on this page restarts the active runtime.</p>
        <details class="profile-path"><summary>Saved profile location</summary><code>${escapeHtml(profilePath)}</code></details>
        <fieldset class="profile-group">
          <legend>Hooks</legend>
          <p>Hooks execute with your local account privileges. Manage them in your local terminal; this page never grants execution trust or runs hooks.</p>
          <div class="controls">
            ${copyCommand("View project hooks", "Inspect hook configuration and its current trust fingerprint.", "codexpro hooks project status --root " + shellQuote(config.defaultRoot))}
            ${copyCommand("Create hook configuration", "Create an empty, untrusted hook file without overwriting an existing file.", "codexpro hooks project init --root " + shellQuote(config.defaultRoot))}
            ${copyCommand("Add a project hook", "Guided local setup: event, executable, argument array and timeout. Adding a hook invalidates prior trust.", "codexpro hooks project add --root " + shellQuote(config.defaultRoot))}
            ${copyCommand("Enable reviewed project hooks", "Review the exact configuration and explicitly confirm its fingerprint locally.", "codexpro hooks project enable --root " + shellQuote(config.defaultRoot))}
            ${copyCommand("Disable project hooks", "Revoke local execution trust without deleting the hook configuration.", "codexpro hooks project disable --root " + shellQuote(config.defaultRoot))}
            ${copyCommand("Global staged-commit safety status", "Inspect the optional user-global commit gate.", "codexpro hooks staged-commit status")}
            ${copyCommand("Enable staged-commit safety", "Enable the packaged commit check for all CodexPro Full workspaces.", "codexpro hooks staged-commit enable")}
            ${copyCommand("Disable staged-commit safety", "Disable only the optional packaged global commit check.", "codexpro hooks staged-commit disable")}
          </div>
        </fieldset>
      </form>
    </section>` };
}

function buildProfilePayload(config: CodexProConfig, existing: WorkspaceProfile, input: AdminProfilePatch): WorkspaceProfile {
  const current = profileValues(config, existing);
  const next: ProfileFormValues = {
    ...current,
    ...input,
    port: input.port ? String(input.port) : current.port,
    requireBashSession: input.requireBashSession ?? current.requireBashSession,
    noInstallCloudflared: input.noInstallCloudflared ?? current.noInstallCloudflared
  };
  if (next.bash === "full" && (existing.accessProfile === "safe" || (!existing.accessProfile && current.bash !== "full"))) {
    throw new Error("Full Bash requires a locally reviewed expanded access profile.");
  }
  next.hostname = normalizePublicHostname(next.hostname);
  if (next.tunnel !== "ngrok" && next.tunnel !== "cloudflare-named" && next.tunnel !== "tailscale") next.hostname = "";
  if (next.tunnel === "openai" && !/^tunnel_[0-9a-f]{32}$/.test(next.openaiTunnelId.trim())) {
    throw new Error("openaiTunnelId must match tunnel_<32 lowercase hexadecimal characters>.");
  }
  next.widgetDomain = normalizeWidgetDomain(next.widgetDomain);
  if ((next.tunnel === "ngrok" || next.tunnel === "cloudflare-named" || next.tunnel === "tailscale") && !next.hostname) {
    throw new Error("hostname is required for ngrok, cloudflare-named, and tailscale profiles.");
  }
  if (next.requireBashSession && !next.bashSession) {
    throw new Error("requireBashSession requires a bashSession value.");
  }

  const token = typeof existing.token === "string" && existing.token ? existing.token : config.authToken ?? "";
  const cloudflareToken = next.tunnel === "cloudflare-named" && typeof existing.cloudflareToken === "string" && existing.cloudflareToken ? existing.cloudflareToken : "";
  const write = effectiveWriteMode(next.mode, next.write);
  const tunnelName = next.tunnel === "cloudflare-named" ? next.tunnelName : "";
  const ngrokConfig = next.tunnel === "ngrok" ? normalizeProfilePath(config.defaultRoot, next.ngrokConfig) : "";
  const openaiTunnelId = next.tunnel === "openai" ? next.openaiTunnelId.trim() : "";
  const tunnelClient = next.tunnel === "openai" ? next.tunnelClient.trim() : "";
  const ngrokFallbackHostname = next.tunnel === "openai"
    ? String(existing.tunnel === "ngrok" ? existing.hostname ?? "" : existing.ngrokFallbackHostname ?? "")
    : String(existing.ngrokFallbackHostname ?? "");
  const ngrokFallbackConfig = next.tunnel === "openai"
    ? String(existing.tunnel === "ngrok" ? existing.ngrokConfig ?? "" : existing.ngrokFallbackConfig ?? "")
    : String(existing.ngrokFallbackConfig ?? "");
  const cloudflareConfig = next.tunnel === "cloudflare-named" ? normalizeProfilePath(config.defaultRoot, next.cloudflareConfig) : "";
  const cloudflareTokenFile = next.tunnel === "cloudflare-named" ? normalizeProfilePath(config.defaultRoot, next.cloudflareTokenFile) : "";
  return {
    port: next.port,
    mode: next.mode,
    tunnel: next.tunnel,
    ...(next.hostname ? { hostname: next.hostname } : {}),
    ...(tunnelName ? { tunnelName } : {}),
    ...(ngrokConfig ? { ngrokConfig } : {}),
    ...(openaiTunnelId ? { openaiTunnelId } : {}),
    ...(tunnelClient ? { tunnelClient } : {}),
    ...(ngrokFallbackHostname ? { ngrokFallbackHostname } : {}),
    ...(ngrokFallbackConfig ? { ngrokFallbackConfig } : {}),
    ...(cloudflareConfig ? { cloudflareConfig } : {}),
    ...(cloudflareTokenFile ? { cloudflareTokenFile } : {}),
    ...(token ? { token } : {}),
    ...(cloudflareToken ? { cloudflareToken } : {}),
    bash: next.bash,
    ...(["native-bash", "wsl", "powershell", "cmd"].includes(existing.bashRuntime ?? "") ? { bashRuntime: existing.bashRuntime } : {}),
    ...(typeof existing.bashExecutable === "string" && existing.bashExecutable ? { bashExecutable: existing.bashExecutable } : {}),
    ...(typeof existing.gitExecutable === "string" && existing.gitExecutable ? { gitExecutable: existing.gitExecutable } : {}),
    bashTranscript: next.bashTranscript,
    ...(next.codexSessions !== "off" ? { codexSessions: next.codexSessions } : {}),
    ...(next.codexDir ? { codexDir: next.codexDir } : {}),
    ...(next.bashSession ? { bashSession: next.bashSession } : {}),
    ...(next.requireBashSession ? { requireBashSession: true } : {}),
    write,
    toolMode: next.toolMode,
    toolCards: next.toolCards,
    ...(next.widgetDomain ? { widgetDomain: next.widgetDomain } : {}),
    analysisEnabled: next.analysisEnabled,
    artifactExportEnabled: next.artifactExportEnabled,
    localServiceProbeEnabled: next.localServiceProbeEnabled,
    goalsEnabled: next.goalsEnabled,
    codeGraphEnabled: next.codeGraphEnabled,
    ...(next.codeGraphExecutable ? { codeGraphExecutable: next.codeGraphExecutable } : {}),
    codeGraphArgs: next.codeGraphArgs,
    lspEnabled: next.lspEnabled,
    ...(next.lspExecutable ? { lspExecutable: next.lspExecutable } : {}),
    lspArgs: next.lspArgs,
    allowGitPush: next.allowGitPush,
    inheritEnv: next.inheritEnv,
    connectionTest: next.connectionTest,
    ...(existing.allowedRoots?.length ? { allowedRoots: existing.allowedRoots } : {}),
    ...(existing.accessProfile ? { accessProfile: existing.accessProfile } : {}),
    ...(existing.hostScopeRoots !== undefined ? { hostScopeRoots: existing.hostScopeRoots } : {}),
    ...(existing.unrestrictedHostAccess !== undefined ? { unrestrictedHostAccess: existing.unrestrictedHostAccess } : {}),
    // Capability flags the Settings form does not render are carried forward
    // so a server-side save can never silently clear a workspace-level opt-in
    // (the gate flag is materialized into the profile by the launcher CLI).
    ...(existing.scriptExecutionApprovalEnabled !== undefined ? { scriptExecutionApprovalEnabled: existing.scriptExecutionApprovalEnabled } : {}),
    ...(next.noInstallCloudflared ? { noInstallCloudflared: true } : {})
  };
}

function profileRevision(profile: WorkspaceProfile): string {
  return createHash("sha256").update(JSON.stringify(sanitizeWorkspaceProfile(profile))).digest("hex");
}

function profileResponse(config: CodexProConfig, providerStatuses?: CapabilityExplanationInput["providerStatuses"], currentConfig = config): Record<string, unknown> {
  const profile = readWorkspaceProfile(config.defaultRoot);
  const runtime = readRuntimeConnection(config.defaultRoot);
  const effective = profileValues(config, profile);
  const currentCapabilities = explainCapabilities({ config: currentConfig, registeredTools: toolNamesForMode(currentConfig), providerStatuses, takesEffect: "current" });
  return redactStructured({
    ok: true,
    profile_path: profile.profilePath ?? profilePathForRoot(config.defaultRoot),
    exists: Boolean(profile.profilePath),
    revision: profileRevision(profile),
    profile: sanitizeWorkspaceProfile(profile),
    effective,
    current_runtime: {
      accessProfile: currentConfig.accessProfile ?? (currentConfig.bashMode === "full" ? "legacy-full" : "safe"),
      toolMode: currentConfig.toolMode,
      localServiceProbeEnabled: currentConfig.localServiceProbeEnabled,
      writeMode: currentConfig.writeMode,
      bashMode: currentConfig.bashMode,
    },
    saved_next_launch: {
      accessProfile: profile.accessProfile ?? (effective.bash === "full" ? "legacy-full" : "safe"),
      accessProfileSelection: "local saved preference or explicit launch override",
      toolMode: effective.toolMode,
      writeMode: effective.write,
      bashMode: effective.bash,
      localServiceProbeEnabled: effective.localServiceProbeEnabled,
    },
    capability_explanations: currentCapabilities,
    runtime_connection: ownsRuntimeRecord(runtime) ? runtime : {},
    runtime: {
      defaultRoot: config.defaultRoot,
      port: config.port,
      bashMode: config.bashMode,
      bashRuntime: config.bashRuntime,
      bashExecutable: config.bashExecutable ?? "",
      gitExecutable: config.gitExecutable ?? "",
      bashTranscript: config.bashTranscript,
      codexSessions: config.codexSessions,
      writeMode: config.writeMode,
      toolMode: config.toolMode,
      toolCards: config.toolCards,
      widgetDomain: config.widgetDomain,
      analysisEnabled: config.analysisEnabled,
      artifactExportEnabled: config.artifactExportEnabled,
      localServiceProbeEnabled: config.localServiceProbeEnabled,
      goalsEnabled: config.goalsEnabled,
      codeGraphEnabled: config.codeGraphEnabled,
      codeGraphExecutable: config.codeGraphExecutable ?? "",
      codeGraphArgs: config.codeGraphArgs,
      lspEnabled: config.lspEnabled,
      lspExecutable: config.lspExecutable ?? "",
      lspArgs: config.lspArgs,
      allowGitPush: config.allowGitPush,
      inheritEnv: config.inheritEnv,
      connectionTest: config.connectionTest,
      authEnabled: Boolean(config.authToken)
    }
  });
}

function jsonError(res: Response, status: number, code: string, message: string, issues?: unknown): void {
  res.status(status).json({
    ok: false,
    error: { code, message, ...(issues ? { issues } : {}) }
  });
}

const LOCAL_FAVICON = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <rect width="64" height="64" rx="16" fill="#2563eb"/>
  <rect x="8" y="8" width="48" height="48" rx="12" fill="#ffffff" fill-opacity=".12" stroke="#ffffff" stroke-opacity=".38"/>
  <path d="M38.4 40.3c-1.8 1.1-3.9 1.7-6.3 1.7-6.1 0-10.3-4.2-10.3-10s4.2-10 10.4-10c2.4 0 4.5.6 6.2 1.7l-2.1 4.1c-1.1-.7-2.3-1-3.8-1-2.9 0-4.9 2.1-4.9 5.2s2 5.2 4.9 5.2c1.5 0 2.8-.4 3.9-1.1l2 4.2Z" fill="#ffffff"/>
</svg>`;

function printHelp(): void {
  console.log(`CodexPro Full MCP HTTP server

Usage:
  codexpro-mcp-http --root /path/to/repo --port 8787
  codexpro-mcp-http --version
  codexpro-mcp-http --help

Set CODEXPRO_HTTP_TOKEN for public/tunnel use.
For trusted local-only testing, set CODEXPRO_ALLOW_NO_HTTP_TOKEN=1.
Most users should run: codexpro start`);
}

function onboardingPage(config: CodexProConfig, nonce: string, providerStatuses?: CapabilityExplanationInput["providerStatuses"], currentConfig = config, policyStatus?: PolicySnapshotStatus): string {
  const localMcp = `http://${config.host}:${config.port}/mcp`;
  const localMcpDisplay = config.authToken ? `${localMcp}?codexpro_token=<redacted>` : localMcp;
  const allowedRoots = config.allowedRoots.map((root) => `<li>${escapeHtml(root)}</li>`).join("");
  const authLabel = config.authToken ? "Token protected" : "Disabled";
  const registeredTools = toolNamesForMode(currentConfig);
  const capabilities = explainCapabilities({ config: currentConfig, registeredTools, providerStatuses, takesEffect: "current" });
  const runtime = readRuntimeConnection(config.defaultRoot);
  const ownsConnection = ownsRuntimeRecord(runtime);
  const transportLabel = ownsConnection ? optionLabel(String(runtime.tunnel || "none")) : "Local MCP";
  const transportStatus = ownsConnection && runtime.transportState === "ready" ? "Ready" : ownsConnection && runtime.transportState === "unavailable" ? "Unavailable" : "Not verified";
  const profileMarkup = profileForm(config, currentConfig);
  const connectionProvider = ownsConnection ? oneOf(runtime.tunnel ?? "none", TUNNELS, "none") : profileValues(config).tunnel;
  const capabilityNames: Record<string, string> = {
    workspace_write: "Workspace writes", bash: "Bash execution", structured_jobs: "Structured jobs",
    durable_goals: "Durable Goals", git_push: "Guarded Git push", analysis: "Repository analysis",
    codegraph: "CodeGraph", lsp: "LSP provider", artifact_export: "Artifact export", local_service_probe: "Local service probe"
  };
  const capabilityRow = (name: string, state: string, reason: string) =>
    `<div class="capability-row"><span class="feature-name">${escapeHtml(name)}</span><span class="pill ${state === "available" ? "" : state === "disabled" ? "neutral" : "warn"}">${escapeHtml(state === "degraded" ? "Unverified" : state.charAt(0).toUpperCase() + state.slice(1))}</span><span class="feature-reason">${escapeHtml(reason)}</span></div>`;
  const capabilityRows = capabilities.map(c => capabilityRow(capabilityNames[c.id] ?? c.id, c.state, c.reason)).concat([
    capabilityRow("Tool cards", config.toolCards ? "available" : "disabled", config.toolCards ? "Rich cards enabled for selected results; Bash returns ordinary transcripts. Rendering depends on the connected MCP client." : "Disabled for this runtime."),
    capabilityRow("Counterfactual Test Lab", registeredTools.includes("challenge_tests") ? "available" : "unavailable", registeredTools.includes("challenge_tests") ? "Run trusted tests in disposable source snapshots." : "Requires Full mode, workspace writes and host Bash."),
    capabilityRow("Offline Contract Lab", registeredTools.includes("simulate_contract") ? "available" : "unavailable", registeredTools.includes("simulate_contract") ? "Generate deterministic offline API response fixtures." : "Requires Full mode.")
  ]).join("");
  const rootArg = shellQuote(config.defaultRoot);
  const sessionArg = shellQuote(config.bashSessionId || "main");
  const githubUrl = "https://github.com/PracticalSwan/CodexPro-Full";
  const releasesUrl = "https://github.com/PracticalSwan/CodexPro-Full/releases";
  const docsUrl = "https://practicalswan.github.io/CodexPro-Full/";
  const chatgptUrl = "https://chatgpt.com/#settings/Connectors";
  const controls = [
    copyCommand("Re-run setup wizard", "Use the CLI for broader profile edits that are intentionally not exposed here.", "codexpro setup"),
    copyCommand("Copy local MCP URL", "Useful for a local MCP client. ChatGPT connects through the tunnel URL instead.", localMcp, localMcpDisplay, "local-mcp"),
    copyCommand("Start without bash", "Restart with file tools but no client-triggered bash tool.", `codexpro start --root ${rootArg} --no-bash`),
    copyCommand("Require explicit bash target", "Restart so bash calls must include this matching session_id.", `codexpro start --root ${rootArg} --bash-session ${sessionArg} --require-bash-session`),
    copyCommand("Show Codex session list", "Restart with read-only local Codex session metadata in full tool mode.", `codexpro start --root ${rootArg} --tool-mode full --codex-sessions metadata`),
    copyCommand("Read Codex transcripts", "Restart with bounded local transcript reads from Codex JSONL history.", `codexpro start --root ${rootArg} --tool-mode full --codex-sessions read`),
    copyCommand("Set full bash transcript default", "For one command, set transcript: full without restarting. This launch option changes the default for all Bash commands.", `codexpro start --root ${rootArg} --bash-transcript full`)
  ].join("");
  return `<!doctype html>
<html lang="en" data-theme="light">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link rel="icon" href="/favicon.ico">
  <title>CodexPro Full Local Control - MCP Workspace Agent</title>
  <script nonce="${nonce}">
    try {
      const savedAppearance = localStorage.getItem("codexpro-appearance");
      if (["system", "light", "dark"].includes(savedAppearance)) document.documentElement.dataset.theme = savedAppearance;
    } catch {}
  </script>
  <style nonce="${nonce}">
    /* Hallmark Ã‚Â· pre-emit critique: P5 H5 E5 S5 R5 V5 */
    /* Hallmark Ã‚Â· macrostructure: Workbench Ã‚Â· genre: modern-minimal Ã‚Â· theme: CC Switch-inspired light manager Ã‚Â· tone: technical admin Ã‚Â· nav: section switcher Ã‚Â· footer: Ft2 Ã‚Â· contrast: pass (40-41) Ã‚Â· mobile: pass (34, 49, 50-57) */
    :root {
      color-scheme: light;
      --font-display: "Geist", "Aptos", ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      --font-body: "Geist", "Aptos", ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      --font-mono: "Fira Code", "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --color-paper: oklch(98.5% 0.004 250);
      --color-surface: oklch(100% 0 0);
      --color-panel: oklch(100% 0 0);
      --color-panel-2: oklch(96.5% 0.008 252);
      --color-row: oklch(99.2% 0.004 250);
      --color-rule: oklch(88% 0.012 250);
      --color-rule-strong: oklch(78% 0.018 250);
      --color-ink: oklch(23% 0.026 255);
      --color-soft: oklch(39% 0.026 255);
      --color-muted: oklch(53% 0.022 255);
      --color-subtle: oklch(64% 0.018 255);
      --color-accent: oklch(58% 0.19 256);
      --color-accent-strong: oklch(50% 0.22 256);
      --color-accent-ink: oklch(99% 0.004 250);
      --color-action: var(--color-accent);
      --color-action-strong: var(--color-accent-strong);
      --color-good: oklch(56% 0.14 154);
      --color-warn: oklch(54% 0.17 256);
      --color-focus: oklch(61% 0.2 256);
      --surface-accent: oklch(95% 0.036 256);
      --surface-good: oklch(94.5% 0.035 154);
      --surface-warn: oklch(95% 0.036 256);
      --surface-hover: oklch(93.5% 0.025 256);
      --shadow-panel: 0 18px 50px oklch(24% 0.03 255 / 0.10);
      --shadow-row: 0 8px 18px oklch(24% 0.03 255 / 0.06);
      --space-1: 0.25rem;
      --space-2: 0.5rem;
      --space-3: 0.75rem;
      --space-4: 1rem;
      --space-5: 1.25rem;
      --space-6: 1.5rem;
      --space-7: 2rem;
      --space-8: 2.5rem;
      --space-9: 3rem;
      --radius-1: 6px;
      --radius-2: 8px;
      --dur-micro: 120ms;
      --dur-short: 180ms;
      --ease-out: cubic-bezier(0.16, 1, 0.3, 1);
      --ease-in: cubic-bezier(0.7, 0, 0.84, 0);
    }
    * { box-sizing: border-box; }
    html,
    body {
      overflow-x: clip;
    }
    body {
      margin: 0;
      min-height: 100vh;
      background: var(--color-paper);
      color: var(--color-ink);
      font: 14px/1.55 var(--font-body);
      letter-spacing: 0;
    }
    a {
      color: inherit;
      text-decoration: none;
    }
    button,
    input,
    select {
      font: inherit;
    }
    main {
      width: min(1240px, calc(100% - (var(--space-4) * 2)));
      margin: 0 auto;
      padding: var(--space-5) 0 var(--space-8);
    }
    .topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--space-4);
      margin-bottom: var(--space-3);
      padding: var(--space-2) 0 var(--space-3);
    }
    .brand {
      display: flex;
      align-items: center;
      gap: var(--space-3);
      min-width: 0;
    }
    .logo {
      display: inline-grid;
      place-items: center;
      width: 42px;
      height: 42px;
      flex: 0 0 auto;
      border: 1px solid var(--color-accent);
      border-radius: 12px;
      background: var(--color-accent);
      color: var(--color-accent-ink);
      box-shadow: var(--shadow-row);
      font: 900 15px/1 var(--font-mono);
    }
    .logo img {
      display: block;
      width: 100%;
      height: 100%;
      border-radius: inherit;
    }
    .brand-kicker {
      display: block;
      color: var(--color-muted);
      font-size: 12px;
      font-weight: 800;
      line-height: 1.1;
      text-transform: uppercase;
    }
    .brand-title {
      display: block;
      overflow-wrap: anywhere;
      color: var(--color-accent);
      font: 900 28px/1 var(--font-display);
    }
    .quick-links {
      display: flex;
      align-items: center;
      justify-content: flex-end;
      gap: var(--space-2);
      flex-wrap: wrap;
    }
    .resource-link,
    .action-link,
    .copy-mini,
    .primary {
      min-height: 44px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      border-radius: var(--radius-2);
      white-space: nowrap;
      transition: background-color var(--dur-short) var(--ease-out),
        border-color var(--dur-short) var(--ease-out),
        color var(--dur-short) var(--ease-out),
        transform var(--dur-micro) var(--ease-out);
    }
    .resource-link,
    .action-link {
      border: 1px solid var(--color-rule);
      background: var(--color-surface);
      color: var(--color-soft);
      font-size: 12px;
      font-weight: 800;
      padding: 0 var(--space-3);
      box-shadow: var(--shadow-row);
    }
    .action-link.primary-link {
      border-color: var(--color-action);
      background: var(--color-action);
      color: var(--color-accent-ink);
    }
    .section-tabs {
      position: sticky;
      top: 0;
      z-index: 6;
      display: flex;
      align-items: center;
      justify-content: flex-start;
      gap: var(--space-1);
      flex-wrap: nowrap;
      overflow-x: auto;
      scrollbar-width: thin;
      margin: 0 0 var(--space-5);
      padding: var(--space-1);
      border: 1px solid var(--color-rule);
      border-radius: 16px;
      background: var(--color-surface);
      box-shadow: var(--shadow-panel);
    }
    .section-tabs a {
      min-height: 40px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      border-radius: 12px;
      color: var(--color-muted);
      font-size: 13px;
      font-weight: 900;
      white-space: nowrap;
      padding: 0 var(--space-4);
    }
    .section-tabs a[aria-current="page"] {
      background: var(--color-accent);
      color: var(--color-accent-ink);
      box-shadow: var(--shadow-row);
    }
    .overview {
      display: grid;
      grid-template-columns: minmax(0, 1.08fr) minmax(330px, 0.52fr);
      gap: var(--space-5);
      align-items: start;
      margin-bottom: var(--space-5);
    }
    .intro-stack {
      display: grid;
      gap: var(--space-5);
      min-width: 0;
    }
    .intro {
      min-width: 0;
      padding: var(--space-6);
      border: 1px solid var(--color-rule);
      border-radius: 18px;
      background: var(--color-surface);
      box-shadow: var(--shadow-panel);
    }
    h1 {
      margin: 0;
      max-width: 18ch;
      font: 900 2rem/1.05 var(--font-display);
      letter-spacing: 0;
      overflow-wrap: anywhere;
    }
    .lead {
      max-width: 64ch;
      margin: var(--space-4) 0 0;
      color: var(--color-soft);
      font-size: 15px;
    }
    .scope-note {
      margin-top: var(--space-5);
      padding-top: var(--space-4);
      border-top: 1px solid var(--color-rule);
      color: var(--color-muted);
      font-size: 13px;
    }
    .run-card,
    .panel {
      min-width: 0;
      border: 1px solid var(--color-rule);
      border-radius: 18px;
      background: var(--color-panel);
      box-shadow: var(--shadow-panel);
    }
    .run-card,
    .panel {
      padding: var(--space-5);
    }
    .run-card h2,
    .panel h2 {
      margin: 0;
      color: var(--color-ink);
      font: 700 16px/1.25 var(--font-display);
      letter-spacing: 0;
    }
    .workspace-grid {
      display: grid;
      grid-template-columns: minmax(0, 1.08fr) minmax(310px, 0.58fr);
      gap: var(--space-5);
      align-items: start;
    }
    .side-stack {
      display: grid;
      gap: var(--space-5);
    }
    .section-head {
      display: flex;
      align-items: start;
      justify-content: space-between;
      gap: var(--space-4);
      margin-bottom: var(--space-4);
    }
    .section-head p,
    .panel > p {
      margin: var(--space-1) 0 0;
      color: var(--color-muted);
      font-size: 13px;
    }
    .status {
      display: grid;
    }
    #overview > .status {
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: var(--space-2);
    }
    #overview > .status .row {
      display: flex;
      flex-direction: column;
      justify-content: center;
      gap: var(--space-1);
      min-width: 0;
      padding: var(--space-3);
      border: 1px solid var(--color-rule);
      border-radius: 10px;
      background: var(--color-row);
    }
    #overview > .status .row:nth-child(3) { grid-column: 1 / -1; }
    .row {
      display: grid;
      grid-template-columns: 132px minmax(0, 1fr);
      gap: var(--space-3);
      padding: var(--space-3) 0;
      border-bottom: 1px solid var(--color-rule);
    }
    .row:last-child { border-bottom: 0; }
    .label {
      color: var(--color-subtle);
      font-size: 11px;
      font-weight: 800;
      text-transform: uppercase;
    }
    code,
    .mono {
      font-family: var(--font-mono);
      color: var(--color-soft);
      overflow-wrap: anywhere;
      font-variant-numeric: tabular-nums;
    }
    .pill {
      display: inline-flex;
      width: fit-content;
      align-items: center;
      min-height: 26px;
      padding: 0 var(--space-2);
      border: 1px solid var(--color-good);
      border-radius: 999px;
      background: var(--surface-good);
      color: var(--color-good);
      font-size: 12px;
      font-weight: 800;
      line-height: 1;
      white-space: nowrap;
    }
    .warn {
      border-color: var(--color-warn);
      background: var(--surface-warn);
      color: var(--color-warn);
    }
    .controls {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: var(--space-3);
    }
    .control {
      display: grid;
      grid-template-columns: minmax(0, 1fr) auto;
      gap: var(--space-3);
      align-items: center;
      min-width: 0;
      min-height: 112px;
      padding: var(--space-4);
      border: 1px solid var(--color-rule);
      border-radius: 18px;
      background: var(--color-row);
      box-shadow: var(--shadow-row);
    }
    .control strong {
      display: block;
      margin-bottom: var(--space-1);
      color: var(--color-ink);
      font-size: 13px;
    }
    .control p {
      margin: 0 0 var(--space-2);
      color: var(--color-muted);
      font-size: 12px;
    }
    .control code {
      display: block;
      padding: var(--space-2);
      border: 1px solid var(--color-rule);
      border-radius: 10px;
      background: var(--color-panel-2);
      line-height: 1.45;
    }
    .steps {
      display: grid;
      gap: var(--space-3);
      margin: 0;
      padding: 0;
      list-style: none;
    }
    .guide-list {
      display: grid;
      gap: var(--space-3);
    }
    .guide-item {
      display: grid;
      grid-template-columns: 28px minmax(0, 1fr);
      gap: var(--space-3);
      padding: var(--space-3);
      border: 1px solid var(--color-rule);
      border-radius: 14px;
      background: var(--color-row);
    }
    .guide-item strong {
      display: block;
      color: var(--color-ink);
      font-size: 13px;
    }
    .guide-item p {
      margin: var(--space-1) 0 0;
      color: var(--color-muted);
      font-size: 12px;
    }
    .steps li {
      display: grid;
      grid-template-columns: 28px minmax(0, 1fr);
      gap: var(--space-3);
      align-items: start;
      color: var(--color-soft);
    }
    .num {
      display: inline-grid;
      place-items: center;
      width: 26px;
      height: 26px;
      border: 1px solid var(--color-accent);
      border-radius: 999px;
      background: var(--color-accent);
      color: var(--color-accent-ink);
      font: 800 11px/1 var(--font-mono);
    }
    .roots {
      margin: var(--space-3) 0 0;
      padding-left: var(--space-5);
      color: var(--color-muted);
    }
    [hidden] { display: none !important; }
    section[id], details[id], article[id] { scroll-margin-top: 72px; }
    .profile-form {
      display: grid;
      gap: var(--space-4);
    }
    .settings-advanced,
    .status-details,
    .profile-path {
      margin-top: var(--space-4);
      border-top: 1px solid var(--color-rule);
      padding-top: var(--space-2);
    }
    .settings-advanced > summary,
    .status-details > summary,
    .profile-path > summary {
      font-weight: 750;
    }
    .settings-advanced summary small,
    .status-details summary small {
      color: var(--color-muted);
      font-size: 11px;
      font-weight: 400;
    }
    .settings-advanced[open] > .form-grid { margin: 8px 0 12px; }
    .settings-advanced.profile-group { margin: 0; padding: 12px 16px; }
    .settings-advanced h3 { font-size: 13px; font-weight: 650; margin: 16px 0 8px; }
    .settings-advanced h3:first-of-type { margin-top: 0; }
    .profile-path code {
      display: block;
      overflow-wrap: anywhere;
    }
    .save-bar {
      position: static;
      z-index: 4;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: var(--space-3);
      padding: var(--space-3);
      border: 1px solid var(--color-rule-strong);
      border-radius: 14px;
      background: var(--color-surface);
      box-shadow: var(--shadow-panel);
    }
    .save-explainer { display: grid; gap: 2px; }
    .save-explainer strong { font-size: 13px; }
    .save-explainer span { color: var(--color-muted); font-size: 11px; }
    .current-url {
      display: grid;
      grid-template-columns: minmax(0, 1fr) auto;
      gap: var(--space-3);
      align-items: center;
      min-width: 0;
      padding: var(--space-4);
      border: 1px solid var(--color-accent);
      border-radius: 18px;
      background: var(--surface-accent);
    }
    .current-url.idle {
      border-color: var(--color-rule);
      background: var(--color-row);
    }
    .current-url span,
    .readonly-grid span {
      display: block;
      margin-bottom: var(--space-1);
      color: var(--color-muted);
      font-size: 11px;
      font-weight: 900;
      text-transform: uppercase;
    }
    .current-url code {
      display: block;
      color: var(--color-ink);
      font-size: 12px;
      line-height: 1.45;
    }
    .current-url p {
      margin: var(--space-2) 0 0;
      color: var(--color-soft);
      font-size: 12px;
    }
    .profile-group {
      min-width: 0;
      margin: 0;
      padding: var(--space-4);
      border: 1px solid var(--color-rule);
      border-radius: 18px;
      background: var(--color-row);
      box-shadow: var(--shadow-row);
    }
    .profile-group legend {
      padding: 0 var(--space-2);
      color: var(--color-ink);
      font: 900 13px/1 var(--font-display);
    }
    .profile-group p {
      margin: 0 0 var(--space-3);
      color: var(--color-muted);
      font-size: 12px;
    }
    .form-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      /* Cells hold label/field pairs; a taller neighbor (e.g. Bash's help note) must not
         stretch a sibling label's rows, which pushed its control down and inflated it. */
      align-items: start;
      gap: var(--space-3);
    }
    .profile-form label {
      display: grid;
      gap: var(--space-2);
      color: var(--color-soft);
      font-size: 12px;
      font-weight: 800;
    }
    .profile-form label span {
      color: var(--color-muted);
      text-transform: uppercase;
    }
    .profile-form input,
    .profile-form select {
      width: 100%;
      min-height: 44px;
      border: 1px solid var(--color-rule);
      border-radius: 12px;
      outline: 2px solid transparent;
      outline-offset: 1px;
      background: var(--color-surface);
      color: var(--color-ink);
      font: 13px/1.25 var(--font-body);
      padding: 0 var(--space-3);
    }
    .field-help {
      min-height: 1lh;
      margin: var(--space-3) 0 var(--space-3) !important;
      color: var(--color-soft) !important;
      font-size: 12px !important;
    }
    .feature-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 8px;
    }
    .profile-form .check-row {
      display: grid;
      grid-template-columns: minmax(0, 1fr) 40px 34px;
      align-items: center;
      gap: 10px;
      min-width: 0;
      min-height: 48px;
      padding: 10px 12px;
      margin: 0;
      border: 1px solid var(--color-rule);
      border-radius: 8px;
      background: var(--color-surface);
      font-size: 13px;
      font-weight: 550;
      cursor: pointer;
    }
    .profile-form .check-row + .check-row { margin-top: 8px; }
    .feature-grid .check-row + .check-row { margin-top: 0; }
    .profile-form .check-row span { grid-column: 1; grid-row: 1; color: var(--color-ink); text-transform: none; overflow-wrap: anywhere; }
    .check-row small { display: block; margin-top: 2px; color: var(--color-muted); font-weight: 400; }
    .profile-form .check-row input {
      grid-column: 2;
      grid-row: 1;
      appearance: none;
      position: relative;
      width: 36px;
      height: 22px;
      min-height: 0;
      margin: 0;
      padding: 0;
      border: 1px solid var(--color-rule-strong);
      border-radius: 999px;
      background: var(--color-panel-2);
      cursor: pointer;
    }
    .profile-form .check-row input::before { content: ""; position: absolute; inset: 3px auto auto 3px; width: 14px; height: 14px; border-radius: 50%; background: var(--color-muted); }
    .profile-form .check-row input:checked { background: var(--color-good); border-color: var(--color-good); }
    .profile-form .check-row input:checked::before { left: 17px; background: white; }
    .check-row::after { content: "Off"; grid-column: 3; grid-row: 1; color: var(--color-muted); text-align: right; font-size: 12px; }
    .check-row:has(input:checked)::after { content: "On"; color: var(--color-good); }
    .check-row:has(input:focus-visible) { outline: 2px solid var(--color-focus); outline-offset: 2px; }
    .readonly-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: var(--space-3);
    }
    .readonly-grid > div {
      min-width: 0;
      padding: var(--space-3);
      border: 1px solid var(--color-rule);
      border-radius: 14px;
      background: var(--color-surface);
    }
    .readonly-grid code {
      display: block;
      font-size: 12px;
      line-height: 1.45;
    }
    .actions {
      display: flex;
      align-items: center;
      gap: var(--space-3);
      min-width: 0;
      flex-wrap: wrap;
    }
    .primary {
      border: 1px solid var(--color-accent);
      background: var(--color-accent);
      color: var(--color-accent-ink);
      cursor: pointer;
      font: 800 13px/1 var(--font-body);
      padding: 0 var(--space-4);
      box-shadow: var(--shadow-row);
    }
    .copy-mini {
      border: 1px solid var(--color-action);
      background: var(--color-action);
      color: var(--color-accent-ink);
      cursor: pointer;
      font: 800 12px/1 var(--font-body);
      padding: 0 var(--space-3);
    }
    .note {
      min-height: 1lh;
      margin: var(--space-1) 0 0;
      color: var(--color-subtle);
      font-size: 12px;
    }
    .scope-list {
      display: grid;
      gap: var(--space-2);
      margin: var(--space-3) 0 0;
      padding: 0;
      list-style: none;
    }
    .scope-list li {
      display: grid;
      grid-template-columns: 112px minmax(0, 1fr);
      gap: var(--space-3);
      padding-block: var(--space-2);
      border-bottom: 1px solid var(--color-rule);
      color: var(--color-muted);
    }
    .scope-list li:last-child {
      border-bottom: 0;
    }
    .scope-list strong {
      color: var(--color-soft);
      font-family: var(--font-mono);
      font-size: 12px;
    }
    .details-panel {
      margin-top: var(--space-5);
    }
    details summary {
      min-height: 44px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--space-3);
      cursor: pointer;
      color: var(--color-ink);
      font: 800 14px/1 var(--font-body);
      list-style: none;
    }
    details summary::-webkit-details-marker {
      display: none;
    }
    details summary::after {
      content: "+";
      color: var(--color-accent);
      font: 800 18px/1 var(--font-mono);
    }
    details[open] summary {
      margin-bottom: var(--space-4);
    }
    details[open] summary::after {
      content: "-";
    }
    .foot {
      margin-top: var(--space-6);
      padding-top: var(--space-4);
      border-top: 1px solid var(--color-rule);
      color: var(--color-subtle);
      font-size: 12px;
    }
    :focus {
      outline: none;
    }
    :focus-visible {
      outline: 2px solid var(--color-focus);
      outline-offset: 2px;
    }
    .profile-form input:focus-visible,
    .profile-form select:focus-visible {
      outline: 2px solid var(--color-focus);
      outline-offset: 1px;
    }
    .resource-link:active,
    .action-link:active,
    .copy-mini:active,
    .primary:active {
      transform: translateY(1px);
    }
    .resource-link:disabled,
    .resource-link[aria-disabled="true"],
    .action-link[aria-disabled="true"],
    .copy-mini:disabled,
    .primary:disabled {
      cursor: not-allowed;
      opacity: 0.55;
    }
    @media (hover: hover) and (pointer: fine) {
      .resource-link:not(:disabled):hover,
      .action-link:hover,
      .copy-mini:not(:disabled):hover,
      .primary:not(:disabled):hover {
        border-color: var(--color-accent);
        background: var(--surface-hover);
        color: var(--color-accent-strong);
        transform: translateY(-1px);
      }
      .action-link.primary-link:hover,
      .copy-mini:not(:disabled):hover,
      .primary:not(:disabled):hover {
        border-color: var(--color-action-strong);
        background: var(--color-action-strong);
        color: var(--color-accent-ink);
      }
      .section-tabs a:not([aria-current="page"]):hover {
        background: var(--surface-hover);
        color: var(--color-accent-strong);
      }
      .profile-form input:not([type="checkbox"]):hover,
      .profile-form select:hover {
        border-color: var(--color-rule-strong);
        background: var(--color-panel-2);
      }
    }
    @media (min-width: 52rem) {
      h1 {
        font-size: 2.45rem;
      }
    }
    @media (max-width: 58rem) {
      .overview,
      .workspace-grid {
        grid-template-columns: 1fr;
      }
      .topbar {
        align-items: flex-start;
        flex-direction: column;
      }
      .quick-links {
        justify-content: flex-start;
      }
      .section-tabs {
        justify-content: flex-start;
      }
    }
    @media (max-width: 42rem) {
      main {
        width: min(100% - (var(--space-3) * 2), 1180px);
        padding-block: var(--space-4) var(--space-7);
      }
      .intro,
      .run-card,
      .panel {
        padding: var(--space-4);
      }
      .section-head {
        align-items: start;
        flex-direction: column;
      }
      h1 {
        font-size: 1.85rem;
      }
      .row,
      .scope-list li {
        grid-template-columns: 1fr;
        gap: var(--space-1);
      }
      .controls,
      .form-grid {
        grid-template-columns: 1fr;
      }
      .control {
        grid-template-columns: 1fr;
      }
      .current-url,
      .readonly-grid {
        grid-template-columns: 1fr;
      }
      .actions {
        align-items: stretch;
        flex-direction: column;
      }
      .save-bar {
        position: static;
        align-items: stretch;
        flex-direction: column;
      }
      .save-bar .actions > button {
        width: 100%;
      }
      .primary {
        width: 100%;
      }
    }
    /* Compact operator workbench: one active view, legible status, aligned controls. */
    main { width: min(1040px, calc(100% - 32px)); padding-top: 16px; }
    .topbar { margin-bottom: 12px; padding: 0; }
    .brand-title { font-size: 23px; font-weight: 750; color: var(--color-ink); }
    .brand-kicker { font-size: 10px; font-weight: 650; }
    .logo { width: 38px; height: 38px; }
    .section-tabs { margin-bottom: 16px; box-shadow: none; border-radius: 10px; flex-wrap: wrap; overflow: visible; }
    .section-tabs a { font-weight: 650; min-height: 36px; padding: 0 16px; border-radius: 6px; }
    .section-tabs a[aria-current="page"] { box-shadow: none; }
    .panel { border-radius: 12px; padding: 20px; box-shadow: 0 2px 6px rgba(20,34,54,.04); }
    .panel h2 { font-size: 17px; font-weight: 650; }
    #overview > .status { grid-template-columns: repeat(12, minmax(0,1fr)); }
    #overview > .status .row { border: 1px solid var(--color-rule); border-radius: 8px; padding: 10px 12px; overflow-wrap: anywhere; }
    #overview > .status .row:nth-child(3) { grid-column: 1 / -1; }
    #overview > .status .row:nth-child(1) { grid-column: span 4; }
    #overview > .status .row:nth-child(2) { grid-column: span 8; }
    #overview > .status .row:nth-child(4), #overview > .status .row:nth-child(5) { grid-column: span 6; }
    #overview > .status .row:nth-child(n+6) { grid-column: span 3; }
    .label { color: var(--color-muted); font-weight: 650; text-transform: none; font-size: 12px; }
    .pill { max-width: 100%; min-height: 24px; white-space: normal; overflow-wrap: anywhere; line-height: 1.3; font-weight: 650; }
    .pill.neutral { color: var(--color-muted); border-color: var(--color-rule); background: var(--color-panel-2); }
    .pill.warn { color: #945200; border-color: #d8b78a; background: #fff7e9; }
    .capability-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin: 22px 0 8px; }
    .capability-head a, .note a { color: var(--color-accent-strong); font-size: 13px; text-decoration: underline; text-underline-offset: 3px; }
    .capability-list { border: 1px solid var(--color-rule); border-radius: 8px; padding: 0 12px; }
    .capability-row { display: grid; grid-template-columns: minmax(130px, .85fr) 105px minmax(0, 2fr); gap: 12px; align-items: center; padding: 10px 0; border-bottom: 1px solid var(--color-rule); }
    .capability-row:last-child { border-bottom: 0; }
    .feature-name { font-size: 13px; font-weight: 600; overflow-wrap: anywhere; }
    .feature-reason { font-size: 12px; color: var(--color-soft); overflow-wrap: anywhere; }
    .profile-group { border-radius: 10px; box-shadow: none; background: var(--color-surface); }
    .profile-group legend { font-size: 14px; font-weight: 650; }
    .theme-picker { display: flex; align-items: center; gap: 6px; color: var(--color-muted); font-size: 12px; }
    .theme-picker select { border: 1px solid var(--color-rule); border-radius: 6px; padding: 7px 8px; background: var(--color-surface); color: var(--color-ink); }
    .access-editor { display: grid; gap: 8px; margin-top: 16px; }
    .access-editor > select { max-width: 320px; }
    .access-editor .field-help { margin: 0 !important; }
    .access-editor textarea { width: 100%; min-height: 90px; resize: vertical; border: 1px solid var(--color-rule); border-radius: 8px; padding: 10px; color: var(--color-ink); background: var(--color-surface); font: 12px/1.5 var(--font-mono); }
    .access-editor textarea:focus-visible { outline: 2px solid var(--color-focus); outline-offset: 2px; }
    [data-scope-editor] { display: grid; gap: 6px; }
    .review-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
    .access-review { display: grid; gap: 8px; padding: 12px; border: 1px solid var(--color-rule); border-radius: 8px; background: var(--color-panel-2); }
    .access-review code { white-space: pre-wrap; user-select: all; font-size: 12px; }
    .access-review button { justify-self: start; }
    [data-access-feedback]:empty { display: none; }
    .access-fallback { grid-column: 1 / -1; width: 100%; }
    .access-fallback > summary { min-height: 32px; font-size: 12px; color: var(--color-muted); }
    .access-fallback .control { min-height: 0; padding: 12px; border-radius: 8px; box-shadow: none; }
    .profile-heading-actions { justify-content: flex-end; flex-shrink: 0; gap: 8px; }
    .profile-heading-actions > button { white-space: normal; padding: 8px 12px; }
    .settings-filter { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; }
    .settings-filter input { width: 100%; min-width: 0; border: 1px solid var(--color-rule); border-radius: 8px; background: var(--color-surface); color: var(--color-ink); padding: 8px 12px; }
    .settings-filter p { margin: 0; flex: 0 0 auto; color: var(--color-muted); font-size: 12px; }
    [data-settings-match] { border-color: var(--color-accent); }
    @media (max-width: 480px) { .review-actions > button { flex: 1 1 auto; white-space: normal; } .settings-filter { align-items: stretch; flex-direction: column; } }
    @media (prefers-color-scheme: dark) {
      :root[data-theme="system"] { color-scheme: dark; --color-paper: #101419; --color-surface: #191f26; --color-panel: #191f26; --color-panel-2: #222a34; --color-row: #1c232b; --color-rule: #364250; --color-rule-strong: #566677; --color-ink: #f0f3f7; --color-soft: #c2cedc; --color-muted: #a6b3c2; --color-subtle: #9ba9b9; --color-accent: #78a9ff; --color-accent-strong: #a2c3ff; --color-accent-ink: #101827; --color-good: #67c6a0; --color-warn: #efb75f; --color-focus: #a2c3ff; --surface-accent: #23364e; --surface-good: #183b31; --surface-warn: #493820; --surface-hover: #293b52; --shadow-panel: none; --shadow-row: none; }
    }
    :root[data-theme="dark"] { color-scheme: dark; --color-paper: #101419; --color-surface: #191f26; --color-panel: #191f26; --color-panel-2: #222a34; --color-row: #1c232b; --color-rule: #364250; --color-rule-strong: #566677; --color-ink: #f0f3f7; --color-soft: #c2cedc; --color-muted: #a6b3c2; --color-subtle: #9ba9b9; --color-accent: #78a9ff; --color-accent-strong: #a2c3ff; --color-accent-ink: #101827; --color-good: #67c6a0; --color-warn: #efb75f; --color-focus: #a2c3ff; --surface-accent: #23364e; --surface-good: #183b31; --surface-warn: #493820; --surface-hover: #293b52; --shadow-panel: none; --shadow-row: none; }
    .pill.warn { color: var(--color-warn); border-color: var(--color-warn); background: var(--surface-warn); }
    .profile-form label { font-weight: 550; }
    .profile-form label span { text-transform: none; color: var(--color-soft); }
    .profile-form input, .profile-form select { border-radius: 8px; min-width: 0; min-height: 40px; }
    .current-url, .save-bar { border-radius: 10px; box-shadow: none; }
    .save-bar .actions { flex-shrink: 0; }
    .save-bar .resource-link:disabled { opacity: .55; cursor: not-allowed; }
    #diagnostics { margin-top: 0; }
    #diagnostics ~ [data-view="diagnostics"] { margin-top: var(--space-5); }
    .steps { margin-top: 18px; }
    .steps li { align-items: center; }
    details summary { justify-content: flex-start; line-height: 1.35; gap: 8px; font-weight: 650; }
    details summary small { margin-left: auto; text-align: right; }
    details summary::after { margin-left: auto; flex: 0 0 auto; }
    details[open] summary { margin-bottom: 12px; }
    .resource-link, .action-link, .primary, .copy-mini { box-shadow: none; font-weight: 650; min-height: 38px; }
    .resource-link:hover, .action-link:hover, .primary:hover, .copy-mini:hover { transform: none; }
    .foot { line-height: 1.45; }
    @media (max-width: 720px) {
      main { width: calc(100% - 24px); }
      .topbar { flex-direction: row; align-items: center; flex-wrap: wrap; }
      .quick-links { min-width: 0; }
      #overview > .status { grid-template-columns: repeat(2,minmax(0,1fr)); }
      #overview > .status .row:not(:nth-child(3)) { grid-column: auto; }
      .feature-grid { grid-template-columns: 1fr; }
      .capability-row { grid-template-columns: minmax(0,1fr) auto; gap: 4px 10px; }
      .feature-reason { grid-column: 1 / -1; }
      .save-bar .actions { flex-shrink: 1; }
    }
    @media (max-width: 480px) {
      .panel { padding: 14px; }
      .topbar { align-items: flex-start; gap: 10px; }
      .quick-links { width: 100%; justify-content: space-between; }
      .profile-heading-actions { flex-direction: row; align-items: center; justify-content: flex-start; max-width: 100%; }
      .save-bar .actions > button, .review-actions > button, .access-review .action-link { white-space: normal; text-align: center; min-width: 0; }
      .section-tabs a { flex: 1 1 40%; padding: 0 8px; }
      .section-head { gap: 8px; }
      #overview > .status { grid-template-columns: minmax(0,1fr); }
      #overview > .status .row:nth-child(n) { grid-column: auto; }
      .brand-title { font-size: 19px; }
      .brand-kicker { font-size: 9px; }
      .profile-group { padding: 12px; }
      details summary { flex-wrap: wrap; }
      details summary small { order: 1; flex-basis: 100%; text-align: left; margin-left: 0; }
    }
    @media (prefers-reduced-motion: reduce) {
      *,
      *::before,
      *::after {
        animation-duration: 150ms !important;
        animation-iteration-count: 1 !important;
        transition-duration: 150ms !important;
      }
    }
  </style>
</head>
<body>
  <main>
    <header class="topbar">
      <div class="brand">
        <span class="logo" aria-hidden="true"><img src="/favicon.ico" alt=""></span>
        <span>
          <span class="brand-kicker">Local control</span>
          <span class="brand-title">CodexPro Full</span>
        </span>
      </div>
      <nav class="quick-links" aria-label="CodexPro Full resources">
        <label class="theme-picker"><span>Appearance</span><select data-theme-choice aria-label="Appearance"><option value="light">Light</option><option value="system">System</option><option value="dark">Dark</option></select></label>
        <a class="resource-link" href="${docsUrl}" target="_blank" rel="noreferrer">Docs</a>
      </nav>
    </header>
    <nav class="section-tabs" aria-label="Page sections">
      <a href="#overview">Status</a>
      <a href="#profile">Settings</a>
      <a href="#connect">Connect</a>
      <a href="#diagnostics">Diagnostics</a>
    </nav>
    <section class="panel" id="overview" data-view="overview" aria-label="Runtime overview">
      <div class="section-head"><div><h2>Runtime overview</h2><p>${policyStatus?.scope === "last_initialized_mcp_session" ? "Policy snapshot of the last initialized MCP session. Other sessions may differ." : "Configured server and next-session policy preview."}</p></div><span class="pill">Local server running</span></div>
      ${policyStatus?.freshness === "changed" ? '<p class="pill warn" role="status">Policy file changed. Reconnect to load the new policy; existing sessions retain their snapshots.</p>' : ""}
      <div class="status">
        <div class="row"><span class="label">Package</span><span class="mono">${escapeHtml(buildIdentity().packageName)} ${escapeHtml(buildIdentity().version)}</span></div>
        <div class="row"><span class="label">Build</span><span class="mono">${escapeHtml(buildIdentity().revision || "unknown")} / ${escapeHtml(buildIdentity().channel)}</span></div>
        <div class="row"><span class="label">Workspace</span><span class="mono">${escapeHtml(config.defaultRoot)}</span></div>
        <div class="row"><span class="label">Transport</span><span>${escapeHtml(transportLabel)} <span class="pill ${transportStatus === "Ready" ? "" : "neutral"}">${escapeHtml(transportStatus)}</span></span><span class="mono">${escapeHtml(config.host)}:${escapeHtml(config.port)}</span></div>
        <div class="row"><span class="label">Authentication</span><span class="pill ${config.authToken ? "" : "warn"}">${escapeHtml(authLabel)}</span></div>
        <div class="row"><span class="label">Access profile</span><strong>${escapeHtml(optionLabel(currentConfig.accessProfile ?? (currentConfig.bashMode === "full" ? "legacy-full" : "safe")))}</strong><a href="#profile">Edit settings and access profile</a></div>
        <div class="row"><span class="label">Tool mode</span><strong>${escapeHtml(optionLabel(currentConfig.toolMode))}</strong></div>
        <div class="row"><span class="label">Write mode</span><strong>${escapeHtml(optionLabel(currentConfig.writeMode))}</strong></div>
        <div class="row"><span class="label">Bash mode</span><strong>${escapeHtml(optionLabel(currentConfig.bashMode))}</strong></div>
      </div>
      <div class="capability-head"><h2>Effective capabilities</h2><a href="#profile">Edit settings</a></div>
      <div class="capability-list">${capabilityRows}</div>
      <details class="status-details">
        <summary>Runtime guardrails <small>Session and output settings</small></summary>
        <div class="status">
          <div class="row"><span class="label">Local MCP</span><span class="mono">${escapeHtml(localMcp)}</span></div>
          <div class="row"><span class="label">Bash transcript</span><span>${escapeHtml(optionLabel(config.bashTranscript))}</span></div>
          <div class="row"><span class="label">Bash session</span><span>${escapeHtml(config.bashSessionId ? config.bashSessionId + (config.requireBashSession ? " (required)" : "") : "Not set")}</span></div>
          <div class="row"><span class="label">Codex sessions</span><span>${escapeHtml(optionLabel(config.codexSessions))}</span></div>
        </div>
      </details>
    </section>
    ${profileMarkup.settings}
    <section class="panel" id="connect" data-view="connect">
        <div class="section-head">
          <div>
          <h2>Connect a client</h2>
            <p>Connect using a Tunnel ID for OpenAI, or a Server URL for HTTP tunnel providers.</p>
          </div>
        </div>
        ${profileMarkup.connection}
        <p class="note">To change your provider, open <a href="#profile">Settings</a> and save for the next launch.</p>
        ${connectionProvider === "none" ? `<p class="note">Local-only access does not provide a public endpoint. Use a local MCP client (Claude Desktop, ZCode), or configure a tunnel in Settings and start it manually.</p>` : connectionProvider === "openai" ? `<ol class="steps">
          <li><span class="num">1</span><span>Open ChatGPT settings and create an app connection.</span></li>
          <li><span class="num">2</span><span>Choose <code>Tunnel</code> as the connection type.</span></li>
          <li><span class="num">3</span><span>Use the saved OpenAI Tunnel ID shown in your connection profile or terminal.</span></li>
          <li><span class="num">4</span><span>Save the connection. The tunnel must be started manually on your computer to become available.</span></li>
        </ol>` : `<ol class="steps">
          <li><span class="num">1</span><span>Open ChatGPT settings and create an app connection.</span></li>
          <li><span class="num">2</span><span>Choose <code>Server URL</code> as the connection type.</span></li>
          <li><span class="num">3</span><span>Paste the public CodexPro Full URL from the terminal.</span></li>
          <li><span class="num">4</span><span>For a personal URL with a private token, choose <code>No Authentication / None</code>. Shared production access requires OAuth or an Authorization header.</span></li>
        </ol>`}
        ${connectionProvider !== "none" ? `<p class="note"><a class="action-link" href="${chatgptUrl}" target="_blank" rel="noreferrer">Open ChatGPT settings</a></p>` : ""}
      <details class="status-details" id="access">
          <summary>Admin boundary</summary>
          <ul class="scope-list">
            <li><strong>/setup</strong><span>this setup and settings page</span></li>
            <li><strong>/admin/profile</strong><span>saved workspace profile API</span></li>
            <li><strong>/admin/diagnostics</strong><span>sanitized local telemetry and tool-surface diagnostics</span></li>
            <li><strong>/healthz</strong><span>authenticated status check</span></li>
            <li><strong>/mcp</strong><span>MCP endpoint for ChatGPT and local clients</span></li>
          </ul>
      </details>
    </section>
    <section class="panel details-panel" id="diagnostics" data-view="diagnostics">
      <div class="section-head">
        <div>
          <h2>Diagnostics</h2>
          <p>Local-only connection, tool-surface, and bounded telemetry state. Prompts, source contents, tokens, and raw command output are not recorded.</p>
        </div>
        <button type="button" class="copy-mini" data-refresh-diagnostics>Refresh</button>
      </div>
      <details class="settings-advanced">
        <summary>Show diagnostic details <small>Sanitized JSON; read-only</small></summary>
        <pre class="mono" data-diagnostics-output>Loading diagnostics...</pre>
      </details>
    </section>
    <details class="panel cli-panel details-panel" id="cli" data-view="diagnostics">
      <summary>CLI controls <small>Commands for special runtime modes</small></summary>
      <p class="note">Copy these for manual restarts. Browser settings never restart your runtime.</p>
      <div class="controls">${controls}</div>
    </details>
    <details class="panel details-panel" id="env-reference" data-view="diagnostics">
      <summary>Advanced environment reference <small>Launch environment variables with their live values</small></summary>
      <p class="note">Launch-infrastructure settings only; workspace and profile preferences stay in the settings form and local editor. Copy a recipe, run it in your shell, then start CodexPro Full manually: bash and zsh use the shown <code>export NAME='value'</code>, PowerShell uses <code>$env:NAME="value"</code>. Changes apply at the next launcher start. Credential variables are never listed.</p>
      <div class="actions"><button type="button" class="copy-mini" data-refresh-env-reference>Refresh</button></div>
      <div data-env-reference>Loading environment reference...</div>
    </details>
    <details class="panel details-panel" data-view="diagnostics">
      <summary>Allowed roots</summary>
      <ul class="roots">${allowedRoots}</ul>
      <p class="note">CodexPro Full rejects workspace access outside these roots.</p>
    </details>
    <footer class="foot">Token-protected local control for this workspace. Public sharing happens only through your chosen tunnel. <a href="${githubUrl}" target="_blank" rel="noreferrer"><u>GitHub</u></a> · <a href="${releasesUrl}" target="_blank" rel="noreferrer"><u>Releases</u></a></footer>
  </main>
  <script nonce="${nonce}">
    const initialUrl = new URL(window.location.href);
    const localSession = /^#local-settings=([0-9]{1,5})[.]([a-f0-9]{64})$/.exec(initialUrl.hash);
    if (localSession) {
      const port = Number(localSession[1]);
      const link = document.querySelector("[data-local-settings-link]");
      if (link && ["127.0.0.1", "localhost", "[::1]"].includes(initialUrl.hostname) && port > 0 && port <= 65535) {
        link.href = "http://127.0.0.1:" + port + "/#" + localSession[2];
        link.hidden = false;
        document.querySelector("[data-local-settings-hint]").hidden = true;
        document.querySelector("[data-access-editor]").hidden = true;
      }
      initialUrl.hash = "profile";
      history.replaceState(null, "", initialUrl.pathname + initialUrl.search + initialUrl.hash);
    }
    const connectorToken = initialUrl.searchParams.get("codexpro_token") || initialUrl.searchParams.get("token") || "";
    if (connectorToken || initialUrl.searchParams.has("codexpro_refresh")) {
      initialUrl.searchParams.delete("codexpro_token");
      initialUrl.searchParams.delete("token");
      initialUrl.searchParams.delete("codexpro_refresh");
      const cleanSearch = initialUrl.searchParams.toString();
      history.replaceState(null, "", initialUrl.pathname + (cleanSearch ? "?" + cleanSearch : "") + initialUrl.hash);
    }
    const themeChoice = document.querySelector("[data-theme-choice]");
    if (themeChoice) {
      themeChoice.value = document.documentElement.dataset.theme;
      const applyTheme = value => { document.documentElement.dataset.theme = value; };
      themeChoice.addEventListener("change", () => {
        applyTheme(themeChoice.value);
        try { localStorage.setItem("codexpro-appearance", themeChoice.value); } catch {}
      });
    }
    const sectionLinks = Array.from(document.querySelectorAll(".section-tabs a"));
    function syncSectionNavigation() {
      const aliases = { "#status": "#overview", "#guide": "#profile", "#access": "#connect", "#cli": "#diagnostics" };
      const requested = aliases[window.location.hash] || window.location.hash;
      const selected = sectionLinks.some(link => link.getAttribute("href") === requested) ? requested : "#overview";
      sectionLinks.forEach(link => {
        if (link.getAttribute("href") === selected) link.setAttribute("aria-current", "page");
        else link.removeAttribute("aria-current");
      });
      document.querySelectorAll("[data-view]").forEach(panel => { panel.hidden = "#" + panel.dataset.view !== selected; });
    }
    function showSelectedView() {
      syncSectionNavigation();
      window.scrollTo(0, 0);
    }
    window.addEventListener("hashchange", showSelectedView);
    window.addEventListener("popstate", showSelectedView);
    document.addEventListener("click", event => {
      const link = event.target instanceof Element ? event.target.closest("a[href^='#']") : null;
      if (!link || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      const hash = link.getAttribute("href");
      if (!sectionLinks.some(item => item.getAttribute("href") === hash)) return;
      event.preventDefault();
      if (location.hash !== hash) history.pushState(null, "", hash);
      showSelectedView();
    });
    syncSectionNavigation();
    document.querySelectorAll("[data-copy], [data-copy-kind]").forEach((button) => {
      button.addEventListener("click", async () => {
        let value = button.getAttribute("data-copy") || "";
        if (button.getAttribute("data-copy-kind") === "local-mcp") {
          const base = button.getAttribute("data-copy-base") || value;
          value = connectorToken ? base + "?codexpro_token=" + encodeURIComponent(connectorToken) : base;
        } else if (button.getAttribute("data-copy-kind") === "server-url") {
          const base = button.getAttribute("data-copy-base") || value;
          value = connectorToken ? base + "?codexpro_token=" + encodeURIComponent(connectorToken) : base;
        }
        try {
          await navigator.clipboard.writeText(value);
          button.textContent = "Copied";
          setTimeout(() => { button.textContent = "Copy"; }, 1400);
        } catch {
          button.textContent = "Select";
        }
      });
    });
    const diagnosticsOutput = document.querySelector("[data-diagnostics-output]");
    const refreshDiagnostics = async () => {
      if (!diagnosticsOutput) return;
      try {
        const headers = connectorToken ? { Authorization: "Bearer " + connectorToken } : {};
        const response = await fetch("/admin/diagnostics", { headers });
        if (!response.ok) throw new Error("Diagnostics request failed: " + response.status);
        diagnosticsOutput.textContent = JSON.stringify(await response.json(), null, 2);
      } catch (error) {
        diagnosticsOutput.textContent = error instanceof Error ? error.message : String(error);
      }
    };
    document.querySelector("[data-refresh-diagnostics]")?.addEventListener("click", refreshDiagnostics);
    refreshDiagnostics();

    const envReferenceOutput = document.querySelector("[data-env-reference]");
    if (envReferenceOutput) {
      const refreshEnvReference = async () => {
        try {
          const headers = connectorToken ? { Authorization: "Bearer " + connectorToken } : {};
          const response = await fetch("/admin/env-reference", { headers });
          if (!response.ok) throw new Error("Environment reference request failed: " + response.status);
          const payload = await response.json();
          const rows = Array.isArray(payload.rows) ? payload.rows : [];
          if (!rows.length) throw new Error("Environment reference returned no rows.");
          const escapeValue = value => String(value ?? "").replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
          const groups = [];
          for (const row of rows) {
            let bucket = groups.find(item => item.name === row.group);
            if (!bucket) { bucket = { name: String(row.group), rows: [] }; groups.push(bucket); }
            bucket.rows.push(row);
          }
          const renderRow = row => {
            const recipe = typeof row.bashRecipe === "string" ? row.bashRecipe : "";
            const currentText = typeof row.current === "string" && row.current !== "" ? row.current : "(unset)";
            const facts = "default " + escapeValue(row.default) + " · range " + escapeValue(row.range) + " · current " + escapeValue(currentText);
            const detail = recipe
              ? "<code>" + escapeValue(recipe) + '</code><p class="field-help">' + facts + "</p>"
              : '<p class="field-help">' + facts + (row.guiCovered ? " · set in the settings form or local editor" : "") + "</p>";
            const button = recipe ? '<button type="button" class="copy-mini" data-copy-env="' + escapeValue(recipe) + '">Copy</button>' : "";
            return '<div class="control"><div><strong>' + escapeValue(row.envVar) + "</strong><p>" + escapeValue(row.description) + "</p>" + detail + "</div>" + button + "</div>";
          };
          const renderGroup = group => "<h3>" + escapeValue(group.name) + '</h3><div class="controls">' + group.rows.map(renderRow).join("") + "</div>";
          envReferenceOutput.innerHTML = groups.map(renderGroup).join("");
        } catch (error) {
          envReferenceOutput.textContent = error instanceof Error ? error.message : String(error);
        }
      };
      document.querySelector("[data-refresh-env-reference]")?.addEventListener("click", refreshEnvReference);
      envReferenceOutput.addEventListener("click", async (event) => {
        const button = event.target instanceof Element ? event.target.closest("[data-copy-env]") : null;
        if (!button) return;
        try {
          await navigator.clipboard.writeText(button.getAttribute("data-copy-env") || "");
          button.textContent = "Copied";
          setTimeout(() => { button.textContent = "Copy"; }, 1400);
        } catch {
          button.textContent = "Select";
        }
      });
      refreshEnvReference();
    }

    const profileForm = document.querySelector("[data-profile-form]");
    const settingsQuery = document.querySelector("[data-settings-query]");
    if (settingsQuery && profileForm) {
      const groups = Array.from(profileForm.querySelectorAll(":scope > .profile-group"));
      const resultLabel = document.querySelector("[data-settings-results]");
      const searchable = groups.map(group => ({group, text: (group.textContent + " " + Array.from(group.querySelectorAll("[name]")).map(el => el.name).join(" ")).toLowerCase(), initiallyOpen: group.open}));
      settingsQuery.addEventListener("input", () => {
        const words = settingsQuery.value.trim().toLowerCase().split(" ").filter(Boolean);
        let count = 0;
        for (const {group, text, initiallyOpen} of searchable) {
          const match = words.every(word => text.includes(word));
          group.hidden = !match;
          group.toggleAttribute("data-settings-match", Boolean(words.length && match));
          if (match) count++;
          if (group.tagName === "DETAILS") group.open = words.length ? match : initiallyOpen;
        }
        if (resultLabel) resultLabel.textContent = words.length ? count + (count === 1 ? " matching section" : " matching sections") : "";
      });
    }
    const accessEditor = document.querySelector("[data-access-editor]");
    if (accessEditor) {
      const choice = accessEditor.querySelector("[data-access-choice]");
      const scopeEditor = accessEditor.querySelector("[data-scope-editor]");
      const scopes = accessEditor.querySelector("[data-scope-paths]");
      const review = accessEditor.querySelector("[data-access-review]");
      const feedback = accessEditor.querySelector("[data-access-feedback]");
      const command = accessEditor.querySelector("[data-access-command]");
      const descriptions = {
        safe: "Restricted native access within configured workspaces.",
        full: "Expanded native access within explicitly configured project roots.",
        unrestricted: "Native access to all accessible mounted filesystem roots after local review. Protected paths, workspace numeric ceilings and operation safeguards remain enforced; repository tool rules and blocked globs do not bind this profile."
      };
      const saved = accessEditor.dataset.savedProfile;
      const initial = saved === "legacy-full" ? "" : saved;
      const fullRoots = JSON.parse(accessEditor.dataset.fullRoots);
      const newline = String.fromCharCode(10);
      let previousChoice = initial;
      let drafts = {full: fullRoots.join(newline)};
      function clearReview() {
        review.hidden = true;
        command.textContent = "";
        feedback.textContent = "";
      }
      function renderAccess() {
        scopeEditor.hidden = choice.value !== "full";
        accessEditor.querySelector("[data-scope-label]").textContent = "Additional project roots";
        accessEditor.querySelector("[data-access-description]").textContent = descriptions[choice.value] || "Select a new explicit profile. Your saved legacy preference is unchanged.";
        scopes.value = drafts[choice.value] || "";
        accessEditor.querySelector("[data-prepare-access]").disabled = !choice.value;
        clearReview();
      }
      choice.addEventListener("change", () => {
        if (previousChoice in drafts) drafts[previousChoice] = scopes.value;
        previousChoice = choice.value;
        renderAccess();
      });
      scopes.addEventListener("input", clearReview);
      accessEditor.querySelector("[data-reset-access]").addEventListener("click", () => {
        drafts = {full: fullRoots.join(newline)};
        previousChoice = initial;
        choice.value = initial;
        renderAccess();
      });
      accessEditor.querySelector("[data-prepare-access]").addEventListener("click", () => {
        clearReview();
        if (!Object.hasOwn(descriptions, choice.value)) return;
        const windows = accessEditor.dataset.platform === "win32";
        const slash = String.fromCharCode(92);
        const apostrophe = String.fromCharCode(39);
        const quote = value => apostrophe + value.split(apostrophe).join(windows ? apostrophe + apostrophe : apostrophe + slash + apostrophe + apostrophe) + apostrophe;
        const paths = choice.value !== "full" ? [] : scopes.value.split(newline).map(value => value.trim()).filter(Boolean);
        const hasControl = value => Array.from(value).some(c => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127 || (windows && [8216, 8217, 8218, 8219].includes(c.charCodeAt(0))));
        const isAbsolute = value => windows ? (/^[A-Za-z]:/.test(value) && (value[2] === slash || value[2] === "/")) || value.startsWith(slash + slash) : value.startsWith("/");
        if (paths.length > 32 || paths.some(value => !isAbsolute(value) || hasControl(value)) || hasControl(accessEditor.dataset.root)) {
          feedback.textContent = "Enter up to 32 absolute directory paths, one per line, without control characters or typographic quotes.";
          return;
        }
        const distinct = new Set(paths.map(value => windows ? value.toLowerCase() : value));
        if (distinct.size !== paths.length) {
          feedback.textContent = "Remove duplicate directory entries before reviewing.";
          return;
        }
        const args = ["codexpro settings set --access-profile", choice.value, "--root", quote(accessEditor.dataset.root)];
        if (choice.value === "full") {
          args.push("--clear-projects");
          for (const value of paths) args.push("--allow-root", quote(value));
        }
        command.textContent = args.join(" ");
        review.hidden = false;
        feedback.textContent = "Review prepared. No settings have changed.";
      });
      accessEditor.querySelector("[data-copy-access]").addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(command.textContent);
          feedback.textContent = "Review command copied. Complete approval locally.";
        } catch {
          feedback.textContent = "Clipboard unavailable. Select and copy the command manually.";
        }
      });
      renderAccess();
    }
    const tunnelSelect = document.querySelector("[data-tunnel-select]");
    const hostnameInput = document.querySelector("[data-hostname-input]");
    const hostnameHelp = document.querySelector("[data-hostname-help]");
    const saveButton = document.querySelector("[data-save-profile]");
    const resetButton = document.querySelector("[data-profile-reset]");
    const dirtyLabel = document.querySelector("[data-profile-dirty]");
    const tokenEnabled = ${config.authToken ? "true" : "false"};
    const refreshProfile = document.querySelector("[data-refresh-profile]");
    if (refreshProfile) {
      if (tokenEnabled && !connectorToken) {
        refreshProfile.disabled = true;
        refreshProfile.title = "Reopen Settings from the authenticated local launcher.";
      }
      refreshProfile.addEventListener("click", () => {
        const target = new URL(location.href);
        if (connectorToken) target.searchParams.set("codexpro_token", connectorToken);
        else target.searchParams.set("codexpro_refresh", "1"); // Force document navigation even in tokenless local mode.
        const localLink = document.querySelector("[data-local-settings-link]");
        target.hash = localSession && localLink && !localLink.hidden ? localSession[0] : "profile";
        location.replace(target.href);
      });
    }
    const serializeProfile = () => JSON.stringify(Array.from(profileForm?.elements || [])
      .filter((control) => control.name)
      .map((control) => [control.name, control.type === "checkbox" ? control.checked : control.value]));
    function captureProfileDefaults() {
      return Array.from(profileForm?.elements || []).filter((control) => control.name).map((control) => ({
        control,
        value: control.value,
        checked: control.checked,
        selected: control.tagName === "SELECT" ? Array.from(control.options).map((option) => option.selected) : null
      }));
    }
    function commitProfileDefaults(captured) {
      // Form.reset() normally restores page-load values. After a successful save,
      // it must instead restore the exact controls submitted to the server.
      for (const { control, value, checked, selected } of captured) {
        if (selected) Array.from(control.options).forEach((option, index) => { option.defaultSelected = selected[index]; });
        else if (control.type === "checkbox") control.defaultChecked = checked;
        else if ("defaultValue" in control) control.defaultValue = value;
      }
    }
    let savedSnapshot = serializeProfile();
    let profileRevision = profileForm?.getAttribute("data-profile-revision") || "";
    let savingProfile = false;
    let persistedProfile = profileForm?.getAttribute("data-profile-exists") === "true";
    function updateProfileDirty() {
      if (!profileForm) return;
      const dirty = serializeProfile() !== savedSnapshot;
      if (dirtyLabel) dirtyLabel.textContent = dirty ? "Unsaved changes" : persistedProfile ? "No unsaved changes" : "Ready to save first profile";
      if (saveButton) saveButton.disabled = savingProfile || (!dirty && persistedProfile);
      if (resetButton) resetButton.disabled = savingProfile || !dirty;
    }
    function updateVisibleTunnelFields() {
      const current = tunnelSelect?.value || "";
      profileForm?.querySelectorAll("[data-tunnel-field]").forEach((field) => {
        field.hidden = !field.getAttribute("data-tunnel-field").split(" ").includes(current);
      });
    }
    profileForm?.addEventListener("input", updateProfileDirty);
    profileForm?.addEventListener("change", updateProfileDirty);
    resetButton?.addEventListener("click", () => {
      profileForm?.reset();
      accessEditor?.querySelector("[data-reset-access]")?.click();
      updateTunnelHelp();
      updateProfileDirty();
      const status = document.querySelector("[data-profile-status]");
      if (status) {
        status.setAttribute("role", "status");
        status.textContent = "Edits discarded. Running settings were not changed.";
      }
    });
    window.addEventListener("beforeunload", (event) => {
      if (!savingProfile && serializeProfile() === savedSnapshot) return;
      event.preventDefault();
      event.returnValue = "";
    });
    function serverPreviewFor(hostname) {
      const clean = String(hostname || "").trim().replace(/^https?:\\/\\//, "").replace(/\\/mcp\\/?$/, "").replace(/\\/+$/, "");
      if (!clean) return "";
      return "https://" + clean + "/mcp" + (tokenEnabled ? "?codexpro_token=<redacted>" : "");
    }
    function updateTunnelHelp() {
      if (!tunnelSelect || !hostnameInput || !hostnameHelp) return;
      const tunnel = tunnelSelect.value;
      const ngrokHost = tunnelSelect.getAttribute("data-ngrok-hostname") || "";
      const cloudflareHost = tunnelSelect.getAttribute("data-cloudflare-hostname") || "";
      if (tunnel === "ngrok" && !hostnameInput.value && ngrokHost) {
        hostnameInput.value = ngrokHost;
        hostnameInput.setAttribute("data-autofilled", "1");
      }
      if (tunnel === "cloudflare-named" && !hostnameInput.value && cloudflareHost) {
        hostnameInput.value = cloudflareHost;
        hostnameInput.setAttribute("data-autofilled", "1");
      }
      if ((tunnel === "openai" || tunnel === "cloudflare" || tunnel === "none") && hostnameInput.getAttribute("data-autofilled") === "1") {
        hostnameInput.value = "";
        hostnameInput.setAttribute("data-autofilled", "0");
      }
      const preview = serverPreviewFor(hostnameInput.value);
      if (tunnel === "openai") {
        hostnameHelp.textContent = "OpenAI Secure MCP Tunnel uses the Tunnel ID above and does not need a public hostname.";
      } else if (tunnel === "cloudflare") {
        hostnameHelp.textContent = "Cloudflare quick tunnel generates the public URL at launch and this page shows it when the launcher reports it.";
      } else if (tunnel === "ngrok") {
        hostnameHelp.textContent = preview ? "Next Server URL preview: " + preview : "Enter the reserved ngrok domain from your local ngrok setup.";
      } else if (tunnel === "cloudflare-named") {
        hostnameHelp.textContent = preview ? "Next Server URL preview: " + preview : "Enter the hostname routed to your Cloudflare named tunnel.";
      } else if (tunnel === "tailscale") {
        hostnameHelp.textContent = preview ? "Next Server URL preview: " + preview : "Enter the Tailscale Funnel hostname for this device.";
      } else {
        hostnameHelp.textContent = "Local-only mode does not expose a public Server URL.";
      }
      updateVisibleTunnelFields();
      updateProfileDirty();
    }
    tunnelSelect?.addEventListener("change", updateTunnelHelp);
    hostnameInput?.addEventListener("input", () => {
      hostnameInput.setAttribute("data-autofilled", "0");
      updateTunnelHelp();
    });
    updateTunnelHelp();


    if (profileForm) {
      profileForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        if (savingProfile) return;
        const form = event.currentTarget;
        const status = document.querySelector("[data-profile-status]");
        const data = Object.fromEntries(new FormData(form).entries());
        const payload = {
          tunnel: data.tunnel,
          hostname: data.hostname,
          tunnelName: data.tunnelName,
          ngrokConfig: data.ngrokConfig,
          openaiTunnelId: data.openaiTunnelId,
          tunnelClient: data.tunnelClient,
          cloudflareConfig: data.cloudflareConfig,
          cloudflareTokenFile: data.cloudflareTokenFile,
          port: Number(data.port),
          mode: data.mode,
          bash: data.bash,
          bashTranscript: data.bashTranscript,
          write: data.write,
          toolMode: data.toolMode,
          toolCards: Boolean(form.elements.toolCards?.checked),
          codexSessions: data.codexSessions,
          codexDir: data.codexDir,
          bashSession: data.bashSession,
          requireBashSession: Boolean(form.elements.requireBashSession?.checked),
          widgetDomain: data.widgetDomain,
          analysisEnabled: Boolean(form.elements.analysisEnabled?.checked),
          artifactExportEnabled: Boolean(form.elements.artifactExportEnabled?.checked),
          localServiceProbeEnabled: Boolean(form.elements.localServiceProbeEnabled?.checked),
          goalsEnabled: Boolean(form.elements.goalsEnabled?.checked),
          codeGraphEnabled: Boolean(form.elements.codeGraphEnabled?.checked),
          codeGraphExecutable: data.codeGraphExecutable,
          codeGraphArgs: data.codeGraphArgs,
          lspEnabled: Boolean(form.elements.lspEnabled?.checked),
          lspExecutable: data.lspExecutable,
          lspArgs: data.lspArgs,
          allowGitPush: Boolean(form.elements.allowGitPush?.checked),
          inheritEnv: Boolean(form.elements.inheritEnv?.checked),
          connectionTest: Boolean(form.elements.connectionTest?.checked),
          noInstallCloudflared: Boolean(form.elements.noInstallCloudflared?.checked)
        };
        const submittedSnapshot = serializeProfile();
        if (persistedProfile) {
          const previous = new Map(JSON.parse(savedSnapshot));
          for (const [key, value] of JSON.parse(submittedSnapshot)) {
            if (Object.is(previous.get(key), value)) delete payload[key];
          }
        }
        const submittedDefaults = captureProfileDefaults();
        savingProfile = true;
        updateProfileDirty();
        if (status) status.textContent = "Saving profile...";
        try {
          const response = await fetch("/admin/profile", {
            method: "POST",
            headers: {
              "content-type": "application/json",
              "If-Match": '"' + profileRevision + '"',
              ...(connectorToken ? { Authorization: "Bearer " + connectorToken } : {})
            },
            body: JSON.stringify(payload)
          });
          const result = await response.json().catch(() => ({}));
          if (!response.ok) throw new Error(result.error?.message || "Save failed");
          profileRevision = result.revision;
          commitProfileDefaults(submittedDefaults);
          savedSnapshot = submittedSnapshot;
          persistedProfile = true;
          profileForm.setAttribute("data-profile-exists", "true");
          const profileBadge = document.querySelector("[data-profile-badge]");
          if (profileBadge) { profileBadge.textContent = "saved"; profileBadge.classList.remove("neutral", "warn"); }
          if (status) {
            status.removeAttribute("role");
            status.setAttribute("role", "status");
            status.textContent = "Profile saved. Your changes apply after you manually restart CodexPro Full.";
          }
        } catch (error) {
          if (status) {
            status.setAttribute("role", "alert");
            status.textContent = error instanceof Error ? error.message : "Save failed";
            status.focus();
          }
        } finally {
          savingProfile = false;
          updateProfileDirty();
        }
      });
    }
  </script>
</body>
</html>`;
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  if (argv.includes("--version") || argv.includes("-v") || argv[0] === "version") {
    console.log(CODEXPRO_VERSION);
    return;
  }
  if (argv.includes("--help") || argv[0] === "help") {
    printHelp();
    return;
  }

  assertNoPackageUpdate();
  const config = loadConfig();
  if (config.requireHttpToken && !config.authToken) {
    throw new Error(
      "CODEXPRO_HTTP_TOKEN is required for this HTTP binding. " +
        "Set CODEXPRO_HTTP_TOKEN, use `codexpro start` to generate one, " +
        "or set CODEXPRO_ALLOW_NO_HTTP_TOKEN=1 only for a trusted local-only setup."
    );
  }
  // Warm the own-process start identity in the background: requestShutdown
  // arms the watchdog from the cached key, so the capture must not sit on the
  // startup or shutdown path (a synchronous PowerShell probe could delay the
  // bind-refusal exit or block teardown for up to ~30 s). The capture runs on
  // a one-shot worker thread so it can never occupy this event loop between
  // bind and the first served response — the observed first-start hang, where
  // the kernel accepted connections nothing answered yet. A capture that has
  // not completed before a shutdown leaves the watchdog unarmed — fail-safe,
  // never a probe on the hot path. Placed after the config refusal so a
  // refused start does not spawn the probe worker.
  warmSelfStartIdentityInBackground();

  const app = express();
  const telemetry = new TelemetryRegistry({ maxEvents: 128 });
  let latestRegisteredTools: string[] = [];
  let policyRegistry = new WorkspacePolicyRegistry(config);
  const logRequests = process.env.CODEXPRO_LOG_REQUESTS === "1";
  const authFailureWindow = new HttpRateWindow(10);
  // Browser Origins must be explicitly trusted, not derived from request Host or
  // forwarded headers. Non-browser MCP clients and tunnel clients can omit Origin.
  const localHttpOrigins = new Set(
    ["localhost", "127.0.0.1", "[::1]"].map(host => new URL(`http://${host}:${config.port}`).origin)
  );
  const allowedMcpOrigins = new Set(localHttpOrigins);
  const queryTokenOption = process.env.CODEXPRO_MCP_ALLOW_QUERY_TOKEN ?? "1";
  if (queryTokenOption !== "0" && queryTokenOption !== "1") {
    throw new Error("CODEXPRO_MCP_ALLOW_QUERY_TOKEN must be 0 or 1.");
  }
  const allowMcpQueryToken = queryTokenOption === "1";
  for (const entry of (process.env.CODEXPRO_MCP_ALLOWED_ORIGINS ?? "").split(",")) {
    const origin = entry.trim();
    if (!origin) continue;
    const parsed = new URL(origin);
    if (!["http:", "https:"].includes(parsed.protocol) || parsed.origin !== origin) {
      throw new Error("CODEXPRO_MCP_ALLOWED_ORIGINS must contain exact HTTP(S) origins without paths, credentials, queries or fragments.");
    }
    allowedMcpOrigins.add(origin);
  }

  function tokenMatches(value: unknown): boolean {
    if (!config.authToken || typeof value !== "string") return false;
    const expected = Buffer.from(config.authToken);
    const actual = Buffer.from(value);
    return expected.length === actual.length && timingSafeEqual(expected, actual);
  }

  // The tunnel-scoped per-run token classifies a session as arriving through
  // the OpenAI tunnel without trusting any caller-supplied client name.
  function tunnelTokenMatches(value: unknown): boolean {
    if (!config.tunnelToken || typeof value !== "string") return false;
    const expected = Buffer.from(config.tunnelToken);
    const actual = Buffer.from(value);
    return expected.length === actual.length && timingSafeEqual(expected, actual);
  }

  const adminRateWindow = new HttpRateWindow(30);

  function adminRateLimit(req: Request, res: Response, next: NextFunction): void {
    const retryAfter = adminRateWindow.consume(req.ip || req.socket.remoteAddress || "local");
    if (retryAfter) {
      res.setHeader("Retry-After", String(retryAfter));
      jsonError(res, 429, "rate_limited", "Too many profile save attempts. Try again in a minute.");
      return;
    }
    next();
  }

  function adminBodyLimit(req: Request, res: Response, next: NextFunction): void {
    const length = Number(req.headers["content-length"] ?? 0);
    if (Number.isFinite(length) && length > 32_768) {
      jsonError(res, 413, "payload_too_large", "Profile request body is too large.");
      return;
    }
    next();
  }

  // Tunnel-class credentials authenticate the delegated MCP client only. The
  // admin surface configures the local runtime and (on profile save) may
  // persist the local bearer token to protected storage, so state-changing
  // admin requests stay local-credential only (D-045). Reads stay allowed:
  // they are redacted and expose no credential material.
  function localCredentialAdminWrite(req: Request, res: Response, next: NextFunction): void {
    const authClass = (req as { codexproAuthClass?: "http-local" | "http-tunnel" }).codexproAuthClass ?? "http-local";
    if (authClass === "http-tunnel") {
      telemetry.record({ stage: "backend", status: "degraded", backend: "http", event: "admin_local_only" });
      failure(res, "admin_local_only");
      jsonError(res, 403, "admin_local_only", "Admin configuration writes require the local credential.");
      return;
    }
    next();
  }

  // The admin endpoint is reachable from any page the operator's browser visits, so a
  // browser-issued cross-origin write is rejected outright. Requests without an Origin
  // header (curl, the CLI, other non-browser clients) are still allowed; a browser cannot
  // forge a JSON body through a simple form post, so those cannot reach the JSON parser.
  function sameOriginAdminRequest(req: Request, res: Response, next: NextFunction): void {
    const origin = req.headers.origin;
    if (origin === undefined) {
      next();
      return;
    }
    const host = req.get("host");
    let originHost: string;
    try {
      const parsed = new URL(origin);
      if (!["http:", "https:"].includes(parsed.protocol) || parsed.origin !== origin) throw new Error("Invalid Origin");
      originHost = parsed.host;
    } catch {
      jsonError(res, 403, "origin_denied", "Cross-origin admin requests are not allowed.");
      return;
    }
    // Compare hosts rather than full origins: behind a tunnel the request arrives over
    // plain HTTP while the browser's Origin says https, but the Host header is forwarded.
    if (!host || originHost !== host) {
      jsonError(res, 403, "origin_denied", "Cross-origin admin requests are not allowed.");
      return;
    }
    next();
  }

  type HttpFailureReason = "auth_failure" | "auth_rate_limited" | "origin_denied" | "host_denied" | "admin_local_only" | "missing_session" | "missing_session_reinitialize" | "invalid_session" | "unknown_session" | "session_expired" | "session_evicted" | "session_history_exhausted" | "capacity_rejected" | "malformed_request" | "payload_too_large" | "transport_interrupted" | "protocol_rejected" | "internal_error";
  const responseReasons = new WeakMap<Response, HttpFailureReason>();
  function failure(res: Response, reason: HttpFailureReason): void { responseReasons.set(res, reason); }
  // Sanitized missing-session detail label (method:class, e.g. DELETE:no_session)
  // carried on the failed response event so the connection verdict can weight
  // known-benign client lifecycle traffic without suppressing the counters.
  const responseSessionStates = new WeakMap<Response, string>();
  function markSessionState(res: Response, label: string): void { responseSessionStates.set(res, label); }
  // Sessionless-but-expected arrivals (GET /mcp probes without a session
  // header, notification-only POSTs) get the same fail-closed 400 session-error
  // envelope, but a correct protocol rejection is handling, not an operational
  // failure. Live clients re-probe GET /mcp after restarts and reconnects, and
  // tunnel/toolbox health traffic does the same, so counting every such arrival
  // as a missing_session fault makes connection diagnostics report healthy
  // deployments as degraded. They are counted informationally under
  // event:sessionless_arrival:<kind> and surfaced additively as
  // sessionless_arrivals/sessionless_kinds. Response-expecting POSTs without a
  // session, and unknown or invalid session ids, remain genuine failures.
  type SessionlessArrivalKind = "sessionless_get" | "sessionless_notification" | "sessionless_discovery_probe";
  const expectedSessionlessArrivals = new WeakMap<Response, SessionlessArrivalKind>();
  function markSessionless(res: Response, kind: SessionlessArrivalKind): void { expectedSessionlessArrivals.set(res, kind); }
  function sessionlessDiagnostics(snapshot: { counters: Record<string, number> }): { sessionless_arrivals: number; sessionless_kinds: Record<string, number> } {
    const prefix = "event:sessionless_arrival:";
    const kinds = Object.fromEntries(
      Object.entries(snapshot.counters)
        .filter(([key]) => key.startsWith(prefix))
        .map(([key, value]) => [key.slice(prefix.length), value])
    );
    return { sessionless_arrivals: Object.values(kinds).reduce((total, value) => total + value, 0), sessionless_kinds: kinds };
  }

  function requestCorrelationId(req: Request): string | undefined {
    const value = (req as Request & { codexproRequestId?: string }).codexproRequestId;
    return typeof value === "string" ? value : undefined;
  }

  app.use((req, res, next) => {
    const incomingRequestId = Array.isArray(req.headers["x-codexpro-request-id"])
      ? req.headers["x-codexpro-request-id"][0]
      : req.headers["x-codexpro-request-id"];
    const requestId = typeof incomingRequestId === "string" && /^[A-Za-z0-9._:-]{1,96}$/.test(incomingRequestId)
      ? incomingRequestId
      : randomUUID();
    (req as Request & { codexproRequestId?: string }).codexproRequestId = requestId;
    res.setHeader("X-CodexPro-Request-Id", requestId);
    if (/^\/mcp\/?$/i.test(req.path)) {
      telemetry.record({ stage: "request_arrival", status: "ok", backend: "http", entityId: requestId });
      let finished = false;
      const recordResponse = (interrupted: boolean) => {
        if (finished) return;
        finished = true;
        const sessionlessKind = expectedSessionlessArrivals.get(res);
        if (sessionlessKind && !interrupted) {
          // The 400 session-error envelope is the protocol-correct answer for a
          // sessionless probe; record the arrival as handled, not failed, so
          // connection health is not degraded by expected client behavior.
          telemetry.record({ stage: "response", status: "ok", backend: "http", entityId: requestId,
            event: "sessionless_arrival:" + sessionlessKind, sessionState: sessionlessKind });
          return;
        }
        const reason = sessionlessKind && interrupted ? "transport_interrupted" : responseReasons.get(res) ?? (res.statusCode >= 500 ? "internal_error" : res.statusCode >= 400 ? "protocol_rejected" : interrupted ? "transport_interrupted" : undefined);
        const failureSessionState = responseSessionStates.get(res);
        telemetry.record({ stage: "response", status: reason ? "error" : "ok", backend: "http", entityId: requestId,
          ...(reason ? { event: "http_" + reason, reason } : req.method === "GET" && !res.writableFinished ? { sessionState: "stream_closed" } : {}),
          ...(reason && failureSessionState ? { sessionState: failureSessionState } : {}) });
      };
      res.once("finish", () => recordResponse(false));
      res.once("close", () => recordResponse(!res.writableFinished && !(req.method === "GET" && res.headersSent && res.statusCode < 400)));
    }
    if (!logRequests) { next(); return; }
    const started = Date.now();
    console.error(`[CodexPro Full] ${req.method} ${req.path} received request_id=${requestId}`);
    res.on("finish", () => {
      console.error(`[CodexPro Full] ${req.method} ${req.path} -> ${res.statusCode} ${Date.now() - started}ms request_id=${requestId}`);
    });
    next();
  });
  app.get("/favicon.ico", (_req, res) => {
    res.setHeader("Cache-Control", "public, max-age=86400");
    res.type("image/svg+xml").send(LOCAL_FAVICON);
  });
  app.use((_req, res, next) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Pragma", "no-cache");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    next();
  });
  app.use("/mcp", (req, res, next) => {
    const origin = req.headers.origin;
    if (origin !== undefined && !allowedMcpOrigins.has(origin)) {
      failure(res, "origin_denied");
      res.status(403).json({
        jsonrpc: "2.0",
        error: { code: -32000, message: "Forbidden: untrusted Origin" }
      });
      return;
    }
    next();
  });

  app.use((req, res, next) => {
    if (!config.authToken) {
      // Tokenless mode is restricted to local listeners; reject DNS-rebinding
      // Host values even when a non-CORS browser request omits Origin.
      const host = req.get("host");
      const canonicalHost = host?.toLowerCase();
      const localHost = canonicalHost && (localHttpOrigins.has(`http://${canonicalHost}`) ||
        (config.port === 80 && canonicalHost.endsWith(":80") && localHttpOrigins.has(`http://${canonicalHost.slice(0, -3)}`)));
      if (!localHost) {
        failure(res, "host_denied");
        res.status(403).send("Forbidden: untrusted Host");
        return;
      }
      next();
      return;
    }
    const bearer = req.headers.authorization?.match(/^Bearer\s+(.+)$/i)?.[1]?.trim();
    const queryToken = typeof req.query.codexpro_token === "string"
      ? req.query.codexpro_token
      : typeof req.query.token === "string"
        ? req.query.token
        : undefined;
    // The local setup/status browser flow still uses query authentication.
    // Header-only mode applies to the MCP endpoint (including Express route aliases).
    const mcpRequest = /^\/mcp\/?$/i.test(req.path);
    const localMatch = tokenMatches(bearer) || ((!mcpRequest || allowMcpQueryToken) && tokenMatches(queryToken));
    const tunnelMatch = localMatch ? false : tunnelTokenMatches(bearer) || ((!mcpRequest || allowMcpQueryToken) && tunnelTokenMatches(queryToken));
    if (localMatch || tunnelMatch) {
      (req as { codexproAuthClass?: "http-local" | "http-tunnel" }).codexproAuthClass = localMatch ? "http-local" : "http-tunnel";
      next();
      return;
    }

    const authRequestId = requestCorrelationId(req);
    telemetry.record({
      stage: "backend", status: "degraded", backend: "http", event: "auth_failure",
      ...(authRequestId ? { entityId: authRequestId } : {})
    });
    const retryAfter = authFailureWindow.consume(req.ip || req.socket.remoteAddress || "local");
    if (retryAfter) {
      res.setHeader("Retry-After", String(retryAfter));
      failure(res, "auth_rate_limited");
      res.status(429).send("Too Many Authentication Attempts");
      return;
    }
    failure(res, "auth_failure");
    res.status(401).send("Unauthorized");
  });

  type TransportRecord = {
    transport: NodeStreamableHTTPServerTransport;
    /** Server-minted requesting-connection identity; approvals bind to it. */
    connectionId: string;
    /** Credential-derived class, never a caller-supplied client name. */
    identitySource: "http-local" | "http-tunnel";
    createdAt: number;
    lastSeenAt: number;
    activeRequests: number;
    activeTools: number;
    requestIds: Set<string>;
    closing?: boolean;
  };

  const transports = new Map<string, TransportRecord>();
  // Keep only bounded recent removal reasons; never expose session IDs in diagnostics.
  const removedSessions = new Map<string, { reason: "session_expired" | "session_evicted" | "session_history_exhausted"; at: number }>();
  let pendingInitializations = 0;
  let sessionInitializations = 0;
  const sessionRetirements = { expired: 0, evicted: 0, history_exhausted: 0 };

  function sessionOccupancy() {
    const busy = [...transports.values()].filter(record => record.activeRequests > 0 || record.activeTools > 0 || record.closing).length;
    const idle = transports.size - busy;
    // Retention visibility: how close the oldest idle session sits to its TTL
    // expiry, so a burst of client-minted sessions reads as bounded churn
    // approaching retirement rather than an unbounded leak.
    const now = Date.now();
    const idleLastSeen = [...transports.values()]
      .filter(record => !(record.activeRequests > 0 || record.activeTools > 0 || record.closing))
      .map(record => record.lastSeenAt);
    return {
      busy_sessions: busy,
      idle_sessions: idle,
      oldest_idle_session_ms: idleLastSeen.length ? Math.max(0, now - Math.min(...idleLastSeen)) : null,
      http_session_ttl_ms: config.httpSessionTtlMs,
      pending_initializations: pendingInitializations,
      session_capacity_blocked: transports.size + pendingInitializations >= config.maxHttpSessions && idle === 0,
      session_initializations: sessionInitializations,
      session_retirements: { ...sessionRetirements }
    };
  }
  const workspaceRegistry = new WorkspaceRegistry(config.allowedRoots);
  const runtimeState = new CodexProRuntimeState();
  const activityRegistry = new ActivityRegistry(new ActivityStore({
    baseDir: config.activityDir, maxRecords: config.maxActivityRecords, maxBytes: config.maxActivityBytes
  }));
  const sessionIdPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

  function requestSessionId(req: Request): string | undefined {
    const value = req.headers["mcp-session-id"];
    return Array.isArray(value) ? value[0] : value;
  }

  // Mirrors the request/notification split used for session request-ID
  // admission: a JSON-RPC message without a response id expects no answer.
  function isNotificationOnlyRequest(body: unknown): boolean {
    const items = Array.isArray(body) ? body : [body];
    return items.length > 0 && items.every((item) => {
      if (!item || typeof item !== "object" || Array.isArray(item)) return false;
      const message = item as { jsonrpc?: unknown; method?: unknown; id?: unknown };
      return message.jsonrpc === "2.0" && typeof message.method === "string" &&
        typeof message.id !== "string" && !(typeof message.id === "number" && Number.isFinite(message.id));
    });
  }
  // Modern MCP SDK clients in auto version-negotiation mode send exactly one
  // id-bearing sessionless `server/discover` POST before any initialize and
  // expect the protocol-correct 400 rejection as their legacy-detection signal:
  // routine re-connection behavior, counted informationally.
  function isEraNegotiationProbeRequest(body: unknown): boolean {
    const items = Array.isArray(body) ? body : [body];
    return items.length > 0 && items.every((item) => {
      if (!item || typeof item !== "object" || Array.isArray(item)) return false;
      return (item as { method?: unknown }).method === "server/discover";
    });
  }
  function hasResponseExpectingItem(body: unknown): boolean {
    const items = Array.isArray(body) ? body : [body];
    return items.some((item) => {
      if (!item || typeof item !== "object" || Array.isArray(item)) return false;
      const id = (item as { id?: unknown }).id;
      return typeof id === "string" || (typeof id === "number" && Number.isFinite(id));
    });
  }

  // Sanitized method dimension for the stale-session detail counters: only the
  // three wire methods are named; anything else aggregates under OTHER.
  function missingSessionMethod(httpMethod: string | undefined): "POST" | "GET" | "DELETE" | "OTHER" {
    return httpMethod === "POST" || httpMethod === "GET" || httpMethod === "DELETE" ? httpMethod : "OTHER";
  }

  function sendSessionError(res: Response, sessionId: string | undefined, expectedSessionless?: SessionlessArrivalKind, missingReason: HttpFailureReason = "missing_session", httpMethod?: string): void {
    const missing = sessionId === undefined;
    const malformed = !missing && !sessionIdPattern.test(sessionId!);
    if (expectedSessionless) markSessionless(res, expectedSessionless);
    else {
      const removed = missing || malformed ? undefined : removedSessions.get(sessionId!);
      failure(res, missing ? missingReason : malformed ? "invalid_session" : removed?.reason ?? "unknown_session");
      // Additive sanitized missing-session diagnostics: HTTP method times the
      // failure class, aggregated counters only - the session id, tokens and
      // payload contents are never recorded (same redaction rules as
      // HttpFailureReason and removedSessions above). A session this runtime
      // itself retired carries its authoritative retirement reason; a
      // well-formed id it never held is never_seen; a request with no session
      // header at all is no_session (the live ChatGPT-era missing_session
      // traffic is predominantly this no-header bucket, so method-level
      // attribution must cover it too). These event:missing_session_detail:*
      // markers surface additively as missing_session_details/
      // missing_session_kinds next to the sessionless fields; the genuine
      // http_failure_reasons classification is unchanged, and stage:"backend"
      // keeps them out of the arrival/dispatch/response totals (the same
      // pure-marker pattern as event:auth_failure). Malformed ids keep only
      // their invalid_session failure classification.
      const classification = missing ? "no_session" : malformed ? undefined : removed ? removed.reason : "never_seen";
      if (classification) {
        const detailLabel = `${missingSessionMethod(httpMethod)}:${classification}`;
        markSessionState(res, detailLabel);
        telemetry.record({ stage: "backend", status: "degraded", backend: "http",
          event: `missing_session_detail:${detailLabel}`,
          sessionState: classification });
      }
    }
    res.status(missing || malformed ? 400 : 404).json({
      jsonrpc: "2.0",
      error: missing
        ? { code: -32000, message: "Bad Request: Mcp-Session-Id header is required" }
        : malformed
          ? { code: -32000, message: "Bad Request: invalid MCP session id" }
          : { code: -32001, message: removedSessions.get(sessionId!)?.reason === "session_history_exhausted"
            ? "MCP session request-ID history exhausted. Initialize a new session and reconcile earlier operation receipts before retrying mutations."
            : "Session not found" },
      id: null
    });
  }

  function closeTransport(record: TransportRecord): void {
    void record.transport.close?.();
  }

  function removeIdle(sessionId: string, record: TransportRecord, reason: "session_expired" | "session_evicted" | "session_history_exhausted"): void {
    transports.delete(sessionId);
    if (reason === "session_expired") sessionRetirements.expired++;
    else if (reason === "session_evicted") sessionRetirements.evicted++;
    else sessionRetirements.history_exhausted++;
    removedSessions.set(sessionId, { reason, at: Date.now() });
    while (removedSessions.size > config.maxHttpSessions * 2) removedSessions.delete(removedSessions.keys().next().value!);
    closeTransport(record);
  }

  function pruneTransports(): void {
    const now = Date.now();
    for (const [id, removed] of removedSessions) if (now - removed.at > config.httpSessionTtlMs) removedSessions.delete(id);
    for (const [sessionId, record] of transports) {
      if (!record.activeRequests && !record.activeTools && now - record.lastSeenAt > config.httpSessionTtlMs) removeIdle(sessionId, record, "session_expired");
    }
  }

  function reserveInitialization(): boolean {
    pruneTransports();
    if (transports.size + pendingInitializations >= config.maxHttpSessions) {
      const oldest = [...transports.entries()].filter(([, record]) => !record.activeRequests && !record.activeTools).sort((a,b) => a[1].lastSeenAt - b[1].lastSeenAt)[0];
      if (!oldest) return false;
      removeIdle(oldest[0], oldest[1], "session_evicted");
    }
    pendingInitializations++;
    return true;
  }

  function getTransport(req: express.Request, sessionId: string | undefined): TransportRecord | undefined {
    if (!sessionId || !sessionIdPattern.test(sessionId)) return undefined;
    pruneTransports();
    const record = transports.get(sessionId);
    const source = (req as { codexproAuthClass?: TransportRecord["identitySource"] }).codexproAuthClass ?? "http-local";
    if (!record || record.closing || record.identitySource !== source) return undefined;
    if (record) record.lastSeenAt = Date.now();
    return record;
  }

  // Active POSTs stay protected until handler settlement AND response closure.
  // Idle GET streams do not pin session capacity indefinitely.
  function protectRequest(record: TransportRecord, res: Response): () => void {
    record.activeRequests++;
    let settled = false, closed = res.destroyed || res.writableFinished, released = false;
    const release = () => {
      if (!released && settled && closed) {
        released = true;
        record.activeRequests--;
        record.lastSeenAt = Date.now();
      }
    };
    const onClose = () => { closed = true; release(); };
    res.once("finish", onClose);
    res.once("close", onClose);
    return () => { settled = true; release(); };
  }

  // JSON-RPC request IDs cannot be reused within an MCP session. Reject before
  // SDK dispatch, including after a disconnected response. Bound the history
  // without evicting old IDs that might otherwise silently execute twice.
  const maxSessionRequestIds = 4096;
  function admitRequestIds(record: TransportRecord, body: unknown, res: Response, sessionId?: string, httpMethod?: string): boolean {
    // A transport-level rejection happens before dispatch. Reject an oversized
    // batch here so its request IDs are never burned from the session history
    // and the same IDs can be admitted again.
    if (Array.isArray(body) && body.length > 100) {
      failure(res, "protocol_rejected");
      res.status(400).json({ jsonrpc: "2.0", error: { code: -32600, message: "MCP batch exceeds 100 entries; request not dispatched. Split the batch and retry." }, id: null });
      return false;
    }
    const ids = new Set<string>();
    for (const item of Array.isArray(body) ? body : [body]) {
      if (!item || typeof item !== "object") continue;
      const message = item as { jsonrpc?: unknown; method?: unknown; id?: unknown };
      if (message.jsonrpc !== "2.0" || typeof message.method !== "string") continue;
      if (typeof message.id !== "string" && !(typeof message.id === "number" && Number.isFinite(message.id))) continue;
      const key = createHash("sha256").update(JSON.stringify(message.id)).digest("hex");
      if (record.requestIds.has(key) || ids.has(key)) {
        failure(res, "protocol_rejected");
        res.status(400).json({ jsonrpc: "2.0", error: { code: -32600, message: "Duplicate MCP request ID; request not dispatched. Reconcile the original request before retrying." }, id: null });
        return false;
      }
      ids.add(key);
    }
    if (record.requestIds.size + ids.size > maxSessionRequestIds) {
      if (sessionId && !record.activeRequests && !record.activeTools) {
        // A terminated MCP session returns 404, which directs conforming clients
        // to initialize again. No request beyond this limit was dispatched.
        removeIdle(sessionId, record, "session_history_exhausted");
        sendSessionError(res, sessionId, undefined, "missing_session", httpMethod);
      } else {
        failure(res, "protocol_rejected");
        res.setHeader("Retry-After", "1");
        res.status(503).json({ jsonrpc: "2.0", error: { code: -32000, message: "MCP session request-ID history limit reached while work is active. Request not dispatched. Reconcile earlier operations; initialize a new session after active work settles." }, id: null });
      }
      return false;
    }
    for (const id of ids) record.requestIds.add(id);
    return true;
  }

  function protectTool(record: TransportRecord): () => void {
    record.activeTools++;
    return () => { record.activeTools--; record.lastSeenAt = Date.now(); };
  }

  const pruneTimer = setInterval(pruneTransports, Math.min(config.httpSessionTtlMs, 60_000));
  pruneTimer.unref();
  // Expired pending approvals resolve without waiting for a consumer to
  // touch them; the sweep is bounded and never deletes a record it cannot
  // verify (see approvalOps.expireSweep).
  const stopApprovalSweep = startApprovalExpirySweep();

  // Settings report the configured default workspace, not another MCP session's selection.
  // Use the same provider and policy checks as the status tool; never initialize or sync here.
  let providerProbe: { registry: WorkspacePolicyRegistry; promise: Promise<CapabilityExplanationInput["providerStatuses"]> } | undefined;
  async function defaultWorkspaceStatus(res: Response) {
    const registeredTools = latestRegisteredTools;
    const registry = registeredTools.length ? policyRegistry : new WorkspacePolicyRegistry(config);
    let currentConfig: CodexProConfig;
    let policyStatus: PolicySnapshotStatus;
    try {
      currentConfig = registry.effectiveConfig(config.defaultRoot);
      policyStatus = registry.snapshotStatus(config.defaultRoot, registeredTools.length ? "last_initialized_mcp_session" : "next_session_preview");
      if (policyStatus.freshness === "unavailable") throw new Error("Policy unavailable");
    }
    catch {
      jsonError(res, 503, "workspace_policy_unavailable", "Applicable workspace policy is invalid or unavailable. Correct the local policy and reconnect.");
      return undefined;
    }
    const providerStatuses = await defaultProviderStatuses(registry);
    return { currentConfig, providerStatuses, registeredTools, policyStatus };
  }
  async function defaultProviderStatuses(registry: WorkspacePolicyRegistry): Promise<CapabilityExplanationInput["providerStatuses"]> {
    if (!config.analysisEnabled || (!config.codeGraphEnabled && !config.lspEnabled)) return [];
    if (providerProbe?.registry === registry) return providerProbe.promise;
    const promise = (async () => {
      try {
        const workspace = new WorkspaceManager(config).defaultWorkspace();
        const policy = registry.ensure(workspace.root);
        if (!policy.effective.analysisEnabled || !toolNamesForMode(policy.effective).includes("code_intelligence_status") || evaluatePolicyRules(toolRulesForPolicy(policy.policy), "code_intelligence_status", ["*"]).effect === "deny") return [];
        return await resolveAnalysisProviders(policy.effective, workspace);
      } catch { return []; }
    })();
    providerProbe = { registry, promise };
    try { return await promise; } finally { if (providerProbe?.promise === promise) providerProbe = undefined; }
  }

  async function serveOnboarding(_req: Request, res: Response): Promise<void> {
    const nonce = randomUUID();
    res.setHeader("Content-Security-Policy", `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'`);
    const status = await defaultWorkspaceStatus(res);
    if (!status) return;
    res.type("html").send(onboardingPage(config, nonce, status.providerStatuses, status.currentConfig, status.policyStatus));
  }
  app.get("/", serveOnboarding);
  app.get("/setup", serveOnboarding);

  app.get("/healthz", (_req, res) => {
    res.json({
      ok: true,
      name: "CodexPro Full",
      packageName: CODEXPRO_PACKAGE_NAME,
      version: CODEXPRO_VERSION,
      build: buildIdentity(),
      runtimeGenerationId: runningGeneration ?? null,
      runtimePid: process.pid,
      defaultRoot: config.defaultRoot,
      allowedRoots: config.allowedRoots,
      accessProfile: config.accessProfile ?? (config.bashMode === "full" ? "legacy-full" : "safe"),
      bashMode: config.bashMode,
      bashTranscript: config.bashTranscript,
      bashSessionId: config.bashSessionId ?? null,
      requireBashSession: config.requireBashSession,
      codexSessions: config.codexSessions,
      writeMode: config.writeMode,
      toolMode: config.toolMode,
      widgetDomain: config.widgetDomain,
      contextDir: config.contextDir,
      authEnabled: Boolean(config.authToken),
      authRequired: Boolean(config.authToken)
    });
  });

  app.get("/admin/diagnostics", async (_req, res) => {
    const jobs = await new JobStore({ baseDir: config.jobDir, maxJobs: config.maxOperationReceipts, maxOutputBytes: config.maxOperationBytes, maxReadBytes: config.maxProcessReadBytes }).list();
    const activeStructuredJobs = jobs.filter((job) => ["queued", "running", "paused"].includes(job.state)).length;
    const currentRuntime = readRuntimeConnection(config.defaultRoot);
    const status = await defaultWorkspaceStatus(res);
    if (!status) return;
    const snapshotCounts = telemetry.snapshot();
    const snapshot = diagnosticsSnapshot(
      status.currentConfig, snapshotCounts, status.registeredTools, toolNamesForMode(status.currentConfig), transports.size,
      {
        runtimeGenerationId: ownsRuntimeRecord(currentRuntime) ? runningGeneration : undefined,
        runtimeTransportState: ownsRuntimeRecord(currentRuntime) ? String(currentRuntime.transportState ?? "unknown") : "unknown",
        activeStructuredJobs,
        sessionOccupancy: sessionOccupancy(),
        registrationObserved: status.registeredTools.length > 0,
        providerStatuses: status.providerStatuses
      }
    );
    // Additive truthfulness fields: sessionless-but-expected arrivals are
    // counted informationally, never as http_failure_reasons.
    const { connection: baseConnection, ...snapshotRest } = snapshot;
    const connection = { ...(baseConnection as Record<string, unknown>), ...sessionlessDiagnostics(snapshotCounts) };
    res.json(redactConfigPaths(config, { ...snapshotRest, connection, policy_snapshot: status.policyStatus }, { labelUnknownPaths: true }));
  });

  // Read-only companion to /admin/diagnostics: launch environment reference for
  // the setup workbench panel. Same read-only posture — authenticated by the
  // shared middleware above, and no credential material appears in any row.
  app.get("/admin/env-reference", (_req, res) => {
    res.json({ rows: envReferenceRows(config) });
  });

  app.get("/admin/profile", async (_req, res) => {
    const status = await defaultWorkspaceStatus(res);
    if (!status) return;
    res.json({ ...profileResponse(config, status.providerStatuses, status.currentConfig), policy_snapshot: status.policyStatus });
  });

  app.post("/admin/profile", localCredentialAdminWrite, sameOriginAdminRequest, adminRateLimit, adminBodyLimit, express.json({ limit: "32kb" }), async (req, res) => {
    if (!req.is("application/json")) {
      jsonError(res, 415, "unsupported_media_type", "Profile settings require application/json.");
      return;
    }
    const parsed = AdminProfilePatch.safeParse(req.body);
    if (!parsed.success) {
      jsonError(res, 400, "invalid_profile", "Invalid profile settings.", parsed.error.flatten());
      return;
    }
    try {
      const status = await defaultWorkspaceStatus(res);
      if (!status) return;
      const existing = readWorkspaceProfile(config.defaultRoot);
      const expectedRevision = req.get("If-Match");
      if (expectedRevision !== undefined && expectedRevision !== '"' + profileRevision(existing) + '"') {
        jsonError(res, 409, "profile_conflict", "Saved settings changed elsewhere. Reload before reapplying edits.");
        return;
      }
      const payload = buildProfilePayload(config, existing, parsed.data);
      const profilePath = saveWorkspaceProfile(config.defaultRoot, payload, existing);
      res.json({
        ...profileResponse(config, status.providerStatuses, status.currentConfig),
        policy_snapshot: status.policyStatus,
        saved: true,
        profile_path: profilePath,
        message: "Saved. Restart CodexPro Full for these profile settings to apply."
      });
    } catch (error) {
      if (error instanceof SettingsConflictError) jsonError(res, 409, "profile_conflict", error.message);
      else jsonError(res, 400, "invalid_profile", error instanceof Error ? error.message : String(error));
    }
  });

  app.all("/admin/profile", (_req, res) => {
    jsonError(res, 405, "method_not_allowed", "Use GET or POST for /admin/profile.");
  });

  app.post("/mcp", express.json({ limit: "20mb" }), async (req, res) => {
    const requestId = requestCorrelationId(req);
    let settleRequest: (() => void) | undefined;
    let reserved = false, initialized = false;
    let newRecord: TransportRecord | undefined;
    try {
      const sessionId = requestSessionId(req);
      let transport: NodeStreamableHTTPServerTransport;

      const existingTransport = getTransport(req, sessionId);
      if (existingTransport) {
        if (!admitRequestIds(existingTransport, req.body, res, sessionId, req.method)) return;
        transport = existingTransport.transport;
        settleRequest = protectRequest(existingTransport, res);
      } else if (sessionId === undefined && isInitializeRequestCompat(req.body)) {
        if (!reserveInitialization()) {
          failure(res, "capacity_rejected");
          res.setHeader("Retry-After", "1");
          res.status(503).json({ jsonrpc: "2.0", error: { code: -32000, message: "MCP session capacity is busy. Retry initialization." }, id: null });
          return;
        }
        reserved = true;
        transport = createHttpTransportCompat({
          sessionIdGenerator: () => randomUUID(),
          onsessioninitialized: (newSessionId: string) => {
            initialized = true;
            if (reserved) { pendingInitializations--; reserved = false; }
            transports.set(newSessionId, newRecord!);
            sessionInitializations++;
            policyRegistry = sessionPolicyRegistry;
            latestRegisteredTools = registeredToolNames(server);
          }
        } as any);

        // The requesting-connection identity is minted here and bound into
        // this session's approvals; the class comes from which credential
        // matched the middleware, never from a caller-supplied client name.
        const connectionId = randomUUID();
        const identitySource = (req as { codexproAuthClass?: "http-local" | "http-tunnel" }).codexproAuthClass ?? "http-local";
        newRecord = { transport, connectionId, identitySource, createdAt: Date.now(), lastSeenAt: Date.now(), activeRequests: 0, activeTools: 0, requestIds: new Set() };
        if (!admitRequestIds(newRecord, req.body, res, undefined, req.method)) return;
        settleRequest = protectRequest(newRecord, res);
        (transport as any).onclose = () => {
          const closedSessionId = (transport as any).sessionId;
          if (closedSessionId) transports.delete(closedSessionId);
        };

        const sessionPolicyRegistry = new WorkspacePolicyRegistry(config);
        const server = createCodexProServer(config, {
          workspaceRegistry,
          policyRegistry: sessionPolicyRegistry,
          telemetryRegistry: telemetry,
          activityRegistry,
          activeSessionCount: () => transports.size,
          sessionOccupancy,
          beginToolExecution: () => protectTool(newRecord!),
          sessionIdentity: { connectionId, identitySource },
          // OpenAI Secure MCP Tunnel caps the whole serialized envelope at
          // 10 MiB. Reserve 1 MiB for protocol/transport metadata; not a delivery guarantee.
          ...(process.env.CODEXPRO_TUNNEL === "openai" ? { maxSerializedToolResultBytes: 9 * 1024 * 1024 } : {}),
          runtimeState,
        });
        await server.connect(transport);
        wireToolCancellation(server, transport);
      } else {
        sendSessionError(res, sessionId,
          sessionId === undefined && isEraNegotiationProbeRequest(req.body) ? "sessionless_discovery_probe"
          : sessionId === undefined && isNotificationOnlyRequest(req.body) ? "sessionless_notification"
          : undefined,
          sessionId === undefined && hasResponseExpectingItem(req.body) ? "missing_session_reinitialize" : "missing_session",
          req.method);
        return;
      }

      const dispatchStarted = Date.now();
      telemetry.record({ stage: "dispatch", status: "ok", backend: "http", ...(requestId ? { entityId: requestId } : {}) });
      await transport.handleRequest(req, res, req.body);
      telemetry.record({ stage: "completion", status: "ok", backend: "http", durationMs: Date.now() - dispatchStarted, ...(requestId ? { entityId: requestId } : {}) });
    } catch (error) {
      failure(res, "internal_error");
      telemetry.record({ stage: "completion", status: "error", backend: "http", errorBoundary: "MCP request handler failed", ...(requestId ? { entityId: requestId } : {}) });
      console.error(error instanceof Error ? error.stack ?? error.message : String(error));
      if (!res.headersSent) {
        res.status(500).json({
          jsonrpc: "2.0",
          error: { code: -32603, message: "Internal CodexPro Full MCP error. Check the local terminal for details." },
          id: null
        });
      }
    } finally {
      settleRequest?.();
      if (reserved) pendingInitializations--;
      if (newRecord && !initialized) closeTransport(newRecord);
    }
  });

  const handleSessionRequest = async (req: express.Request, res: express.Response) => {
    const requestId = requestCorrelationId(req);
    const sessionId = requestSessionId(req);
    const record = getTransport(req, sessionId);
    if (!record) {
      sendSessionError(res, sessionId, sessionId === undefined && req.method === "GET" ? "sessionless_get" : undefined, undefined, req.method);
      return;
    }
    if (req.method === "DELETE" && (record.activeRequests || record.activeTools)) {
      // Session deletion is not cancellation. Keep admitted work pinned and
      // refuse termination until execution and response settlement are known.
      failure(res, "protocol_rejected");
      res.status(405).json({ jsonrpc: "2.0", error: { code: -32000, message: "MCP session has active execution. Termination is unavailable until work settles; reconcile operation receipts." }, id: null });
      return;
    }
    const dispatchStarted = Date.now();
    telemetry.record({ stage: "dispatch", status: "ok", backend: "http", ...(requestId ? { entityId: requestId } : {}) });
    if (req.method === "DELETE") record.closing = true;
    const settleRequest = req.method === "DELETE" ? protectRequest(record, res) : undefined;
    try {
      await record.transport.handleRequest(req, res);
      if (req.method === "DELETE" && sessionId && res.statusCode < 400) transports.delete(sessionId);
      telemetry.record({ stage: "completion", status: "ok", backend: "http", durationMs: Date.now() - dispatchStarted, ...(requestId ? { entityId: requestId } : {}) });
    } catch (error) {
      failure(res, "internal_error");
      telemetry.record({ stage: "completion", status: "error", backend: "http", errorBoundary: "MCP session handler failed", ...(requestId ? { entityId: requestId } : {}) });
      throw error;
    } finally {
      if (req.method === "DELETE" && sessionId && transports.get(sessionId) === record) record.closing = false;
      settleRequest?.();
    }
  };

  app.get("/mcp", handleSessionRequest);
  app.delete("/mcp", handleSessionRequest);

  app.use((error: unknown, req: Request, res: Response, next: NextFunction) => {
    if (!error || typeof error !== "object" || !("type" in error)) {
      next(error);
      return;
    }
    const type = String((error as { type?: unknown }).type ?? "");
    if (type !== "entity.parse.failed" && type !== "entity.too.large") {
      next(error);
      return;
    }
    const status = type === "entity.too.large" ? 413 : 400;
    if (/^\/mcp\/?$/i.test(req.path)) {
      failure(res, status === 413 ? "payload_too_large" : "malformed_request");
      res.status(status).json({
        jsonrpc: "2.0",
        error: {
          code: type === "entity.too.large" ? -32000 : -32700,
          message: type === "entity.too.large" ? "Payload too large." : "Parse error."
        },
        id: null
      });
      return;
    }
    if (req.path === "/admin/profile") {
      jsonError(
        res,
        status,
        type === "entity.too.large" ? "payload_too_large" : "invalid_json",
        type === "entity.too.large" ? "Request body is too large." : "Request body must be valid JSON."
      );
      return;
    }
    next(error);
  });

  // Terminal error boundary: anything not handled above reaches Express's
  // default handler, which in a non-production NODE_ENV renders the error
  // stack into the response body — an information leak to authenticated
  // remote peers (absolute install paths, function names, line numbers).
  // End the chain with static envelopes instead, log a bounded server-side
  // diagnostic (the stack left the response but must not vanish from the
  // operator's terminal), and honor a body-parser 4xx status so a client
  // input fault is never misreported as an internal error.
  app.use((error: unknown, req: Request, res: Response, next: NextFunction) => {
    if (res.headersSent) {
      next(error);
      return;
    }
    const rawStatus = Number((error as { status?: unknown } | null)?.status ?? (error as { statusCode?: unknown } | null)?.statusCode ?? 500);
    const status = Number.isInteger(rawStatus) && rawStatus >= 400 && rawStatus <= 499 ? rawStatus : 500;
    console.error(`[CodexPro Full] request error on ${req.method} ${req.path}: ${redactSensitiveText(String(error instanceof Error ? error.message : error)).replace(/\s+/g, " ").slice(0, 400)}`);
    if (/^\/mcp\/?$/i.test(req.path)) {
      if (status === 500) failure(res, "internal_error");
      res.status(status).json({ jsonrpc: "2.0", error: { code: status === 500 ? -32603 : -32000, message: status === 500 ? "Internal error." : "Request rejected." }, id: null });
      return;
    }
    jsonError(res, status, status === 500 ? "internal_error" : "bad_request", status === 500 ? "Internal error." : "Request rejected.");
  });

  const httpServer = app.listen(config.port, config.host, () => {
    console.error(`[CodexPro Full] HTTP MCP listening on http://${config.host}:${config.port}/mcp`);
    console.error(`[CodexPro Full] defaultRoot=${config.defaultRoot}`);
    console.error(`[CodexPro Full] allowedRoots=${config.allowedRoots.join(", ")}`);
    console.error(`[CodexPro Full] bashMode=${config.bashMode}`);
    console.error(`[CodexPro Full] writeMode=${config.writeMode}`);
    console.error(`[CodexPro Full] widgetDomain=${config.widgetDomain}`);
  });
  // A bind refusal (port in use or reserved) must surface as one bounded line
  // and a non-zero exit, not an unhandled error-event stack.
  httpServer.on("error", (error: NodeJS.ErrnoException) => {
    console.error(`[CodexPro Full] HTTP listener failed on ${config.host}:${config.port}: ${redactSensitiveText(String(error.code ? `${error.code}: ${error.message}` : error.message)).slice(0, 300)}`);
    process.exitCode = 1;
    setImmediate(() => process.exit(1));
  });

  let shuttingDown = false;
  const shutdown = async (): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    clearInterval(pruneTimer);
    stopApprovalSweep();
    for (const record of transports.values()) closeTransport(record);
    transports.clear();
    await runtimeState.close();
    await new Promise<void>((resolve) => httpServer.close(() => resolve()));
  };
  let shutdownRequested = false;
  const requestShutdown = (): void => {
    // A signal, the IPC disconnect and the parent-loss poll can each report
    // the same shutdown; they share one watchdog.
    if (shutdownRequested) return;
    shutdownRequested = true;
    // A close step can block the event loop (synchronous state flushing on a
    // slow disk), which would never fire an in-process force timer. The
    // detached watchdog enforces the shutdown bound from outside this process
    // and signals only this exact instance, armed from the cached self
    // identity (warmed at boot) so shutdown never stalls on an identity probe
    // in the normal case. Probes in the watchdog process cost real time
    // (PowerShell on Windows), so the force can land a probe cycle past the
    // deadline; it stays bounded and identity-verified.
    spawnShutdownWatchdog({ pid: process.pid, startKey: processStartIdentity(process.pid), forceAfterMs: 6_000 });
    void shutdown().then(
      () => process.exit(0),
      (error) => { console.error(error instanceof Error ? error.stack ?? error.message : String(error)); process.exit(1); }
    );
  };
  process.once("SIGINT", requestShutdown);
  process.once("SIGTERM", requestShutdown);
  // Only launcher-spawned HTTP children have an IPC channel. Parent loss
  // closes that channel without requiring PID scans or inferred ownership.
  // The bounded poll is a belt to the disconnect event's suspenders: a lost
  // parent-loss notification must not leave an orphaned server behind.
  if (typeof process.send === "function") {
    process.once("disconnect", requestShutdown);
    const parentLossPoll = setInterval(() => { if (!process.connected) requestShutdown(); }, 1_000);
    parentLossPoll.unref();
    if (!process.connected) requestShutdown();
  }
}

main().catch((error) => {
  console.error(error instanceof Error ? error.stack ?? error.message : String(error));
  process.exit(1);
});
