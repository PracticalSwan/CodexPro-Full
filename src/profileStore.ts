import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { isFullyQualifiedNativePath } from "../scripts/native-path.mjs";
import type { AccessProfile, BashMode, BashRuntimePreference, BashTranscriptMode, CodexSessionsMode, ToolMode, WriteMode } from "./config.js";
import { expandHome } from "./config.js";
import { readSettingsJson, updateSettingsJson, SettingsConflictError } from "../scripts/settings-storage.mjs";

export type TunnelMode = "openai" | "none" | "cloudflare" | "cloudflare-named" | "ngrok" | "tailscale";
export type ConnectorMode = "agent" | "handoff" | "pro";

export interface WorkspaceProfile {
  version?: number;
  root?: string;
  updatedAt?: string;
  profilePath?: string;
  port?: string;
  mode?: ConnectorMode | string;
  tunnel?: TunnelMode | string;
  hostname?: string;
  tunnelName?: string;
  ngrokConfig?: string;
  ngrokFallbackHostname?: string;
  ngrokFallbackConfig?: string;
  openaiTunnelId?: string;
  tunnelClient?: string;
  cloudflareConfig?: string;
  cloudflareTokenFile?: string;
  cloudflareToken?: string;
  token?: string;
  accessProfile?: Exclude<AccessProfile, "legacy-full">;
  /** Legacy scoped preference; never silently broaden it during migration. */
  hostScopeRoots?: string[];
  /** Set only after local review of the native Unrestricted access model. */
  unrestrictedHostAccess?: boolean;
  bash?: BashMode | string;
  bashRuntime?: BashRuntimePreference | string;
  bashExecutable?: string;
  gitExecutable?: string;
  bashTranscript?: BashTranscriptMode | string;
  codexSessions?: CodexSessionsMode | string;
  codexDir?: string;
  bashSession?: string;
  requireBashSession?: boolean;
  write?: WriteMode | string;
  toolMode?: ToolMode | string;
  toolCards?: boolean;
  widgetDomain?: string;
  analysisEnabled?: boolean;
  artifactExportEnabled?: boolean;
  localServiceProbeEnabled?: boolean;
  scriptExecutionApprovalEnabled?: boolean;
  goalsEnabled?: boolean;
  codeGraphEnabled?: boolean;
  codeGraphExecutable?: string;
  codeGraphArgs?: string[];
  lspEnabled?: boolean;
  lspExecutable?: string;
  lspArgs?: string[];
  allowGitPush?: boolean;
  inheritEnv?: boolean;
  connectionTest?: boolean;
  noInstallCloudflared?: boolean;
  allowedRoots?: string[];
  /** Per-project-hook switches; key = stable hook id (h + 16 hex), value false = that individual hook is disabled. */
  hookOverrides?: Record<string, boolean>;
}

export interface RuntimeConnection {
  version?: number;
  root?: string;
  pid?: number;
  pidStartKey?: string;
  updatedAt?: string;
  endpoint?: string;
  localBase?: string;
  localStatusUrl?: string;
  runtimePid?: number | null;
  runtimePidStartKey?: string | null;
  accessProfile?: AccessProfile;
  tunnel?: TunnelMode | string;
  mode?: ConnectorMode | string;
  bash?: BashMode | string;
  bashTranscript?: BashTranscriptMode | string;
  codexSessions?: CodexSessionsMode | string;
  bashSession?: string;
  requireBashSession?: boolean;
  write?: WriteMode | string;
  toolMode?: ToolMode | string;
  toolCards?: boolean;
  runtimeGenerationId?: string;
  transportState?: "ready" | "unavailable" | "unknown";
  analysisEnabled?: boolean;
  artifactExportEnabled?: boolean;
  localServiceProbeEnabled?: boolean;
  scriptExecutionApprovalEnabled?: boolean;
  goalsEnabled?: boolean;
  codeGraphEnabled?: boolean;
  lspEnabled?: boolean;
  allowGitPush?: boolean;
  inheritEnv?: boolean;
}

export function codexProHome(): string {
  const customHome = process.env.CODEXPRO_HOME;
  return customHome ? path.resolve(expandHome(customHome)) : path.join(os.homedir(), ".codexpro");
}

function userProbePreference(): boolean {
  try {
    const raw = readSettingsJson(path.join(codexProHome(), "user-preferences.json"));
    return Boolean(raw && typeof raw === "object" && !Array.isArray(raw) && (raw as { localServiceProbeEnabled?: unknown }).localServiceProbeEnabled === true);
  } catch {
    return false; // Missing/invalid preferences never turn on the default-off probe.
  }
}

function userScriptApprovalPreference(): boolean {
  try {
    const raw = readSettingsJson(path.join(codexProHome(), "user-preferences.json"));
    return Boolean(raw && typeof raw === "object" && !Array.isArray(raw) && (raw as { scriptExecutionApprovalEnabled?: unknown }).scriptExecutionApprovalEnabled === true);
  } catch {
    return false; // Missing/invalid preferences never turn on the default-off gate.
  }
}

function userDefaultProfile(): WorkspaceProfile {
  return {
    ...(userProbePreference() ? { localServiceProbeEnabled: true } : {}),
    ...(userScriptApprovalPreference() ? { scriptExecutionApprovalEnabled: true } : {})
  };
}

export function profileDir(): string {
  return path.join(codexProHome(), "profiles");
}

function canonicalRootForIdentity(root: string): string {
  if (!isFullyQualifiedNativePath(root)) throw new Error("Invalid saved workspace root. Review local settings.");
  const resolved = path.resolve(root);
  try {
    return fs.realpathSync.native(resolved);
  } catch {
    return resolved;
  }
}

export function profileIdForRoot(root: string): string {
  return createHash("sha256").update(canonicalRootForIdentity(root)).digest("hex").slice(0, 24);
}

export function profilePathForRoot(root: string): string {
  return path.join(profileDir(), `${profileIdForRoot(root)}.json`);
}

export function runtimeDir(): string {
  return path.join(codexProHome(), "runtime");
}

export function runtimeStatusPathForRoot(root: string): string {
  return path.join(runtimeDir(), `${profileIdForRoot(root)}.json`);
}

export function readWorkspaceProfile(root: string): WorkspaceProfile {
  const inherited = userDefaultProfile();
  const profilePath = profilePathForRoot(root);
  const typed = readSettingsJson<WorkspaceProfile>(profilePath);
  if (!typed) return inherited;
  if (typed.root !== undefined && (!isFullyQualifiedNativePath(typed.root) || canonicalRootForIdentity(typed.root) !== canonicalRootForIdentity(root))) throw new Error("Saved settings workspace identity mismatch. Review local settings.");
  if (typed.accessProfile !== undefined && (!["safe", "full", "unrestricted"].includes(typed.accessProfile) || typed.root !== canonicalRootForIdentity(root))) {
    throw new Error("Invalid saved access preference or workspace identity. Review local settings.");
  }
  if (typed.allowedRoots !== undefined && (!Array.isArray(typed.allowedRoots) || typed.allowedRoots.some(scope => !isFullyQualifiedNativePath(scope)))) {
    throw new Error("Invalid saved project roots. Review local settings.");
  }
  if (typed.hostScopeRoots !== undefined && (!Array.isArray(typed.hostScopeRoots) || typed.hostScopeRoots.some(scope => !isFullyQualifiedNativePath(scope)))) {
    throw new Error("Invalid saved host scope roots. Review local settings.");
  }
  if (typed.unrestrictedHostAccess !== undefined && (typeof typed.unrestrictedHostAccess !== "boolean" || (typed.unrestrictedHostAccess && typed.accessProfile !== "unrestricted"))) {
    throw new Error("Invalid saved Unrestricted preference. Review local settings.");
  }
  if (typed.hookOverrides !== undefined) {
    const raw = typed.hookOverrides as unknown;
    const entries = raw !== null && typeof raw === "object" && !Array.isArray(raw) ? Object.entries(raw as Record<string, unknown>) : null;
    if (!entries || entries.length > 64 || entries.some(([key, value]) => !/^h[0-9a-f]{16}$/.test(key) || typeof value !== "boolean")) {
      throw new Error("Invalid saved hook overrides. Review local settings.");
    }
  }
  const { syncCallDeadlineMode: _oldMode, syncCallDeadlineMs: _oldMs, ...active } = typed as WorkspaceProfile & { syncCallDeadlineMode?: unknown; syncCallDeadlineMs?: unknown };
  return { ...inherited, ...active, profilePath };
}

export function saveWorkspaceProfile(root: string, profile: WorkspaceProfile, expected?: WorkspaceProfile): string {
  // Capability flags (analysisEnabled … scriptExecutionApprovalEnabled) are
  // preserved by the CALLER's payload (capabilityProfileEntries in the
  // launcher CLI, the HTTP save's carry-forward in src/http.ts): a future
  // writer that omits them silently clears the workspace-level opt-ins.
  const canonicalRoot = canonicalRootForIdentity(root);
  const filePath = profilePathForRoot(canonicalRoot);
  const { profilePath: _profilePath, syncCallDeadlineMode: _oldMode, syncCallDeadlineMs: _oldMs, ...rest } = profile as WorkspaceProfile & { syncCallDeadlineMode?: unknown; syncCallDeadlineMs?: unknown };
  updateSettingsJson<WorkspaceProfile>(filePath, () => {
    const current = readWorkspaceProfile(canonicalRoot);
    if (expected !== undefined && JSON.stringify(current) !== JSON.stringify(expected)) throw new SettingsConflictError();
    return {
      ...userDefaultProfile(),
      // Hook switches are managed by the hooks commands and are not known to
      // every writer (the HTTP Settings save builds a profile from request
      // fields that never include them): carry the recorded switches forward
      // unless the incoming profile carries its own map — the hooks writer
      // passes an explicit map, including deletions when a switch is turned
      // back on. The carried map is the one validated by the read above.
      ...(current.hookOverrides !== undefined ? { hookOverrides: current.hookOverrides } : {}),
      ...rest,
      version: 1, root: canonicalRoot, updatedAt: new Date().toISOString()
    };
  });
  return filePath;
}

export function sanitizeWorkspaceProfile(profile: WorkspaceProfile): WorkspaceProfile {
  if (!profile || !Object.keys(profile).length) return {};
  const { token, cloudflareToken, ...rest } = profile;
  return {
    ...rest,
    ...(token ? { token: "<saved>" } : {}),
    ...(cloudflareToken ? { cloudflareToken: "<saved>" } : {})
  };
}

export function readRuntimeConnection(root: string): RuntimeConnection {
  const runtimePath = runtimeStatusPathForRoot(root);
  // Status observation cannot establish that an orphaned child has exited.
  // Preserve the record for explicit lifecycle reconciliation; never delete on read.
  try {
    const runtime = readSettingsJson<RuntimeConnection>(runtimePath);
    if (!runtime || typeof runtime.pid !== "number" || !processIsAlive(runtime.pid)) return {};
    if (typeof runtime.root !== "string" || canonicalRootForIdentity(runtime.root) !== canonicalRootForIdentity(root)) return {};
    return runtime;
  } catch {
    // Concurrent replacement, malformed data or an unsafe storage identity is
    // unverified runtime state, not evidence that the runtime has stopped.
    return {};
  }
}

function processIsAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return Boolean(error && typeof error === "object" && "code" in error && error.code === "EPERM");
  }
}
