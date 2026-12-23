import fs from "node:fs";
import { createHash } from "node:crypto";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { isFullyQualifiedNativePath, unsafeWindowsPathComponent } from "../scripts/native-path.mjs";
export { unsafeWindowsPathComponent };
import { Minimatch } from "minimatch";
import type { CodexProConfig } from "./config.js";
import { expandHome, WORKSPACE_POLICY_FILE } from "./config.js";

export interface Workspace {
  id: string;
  root: string;
  openedAt: string;
}

// Directory identities are internal, never serialized into tool results or
// confused with durable, path-derived receipt/store identifiers.
type DirectoryIdentity = string;
const workspaceRootIdentities = new WeakMap<Workspace, DirectoryIdentity>();
function directoryObjectIdentity(root: string): DirectoryIdentity {
  const stat = fs.lstatSync(root, { bigint: true });
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.ino === 0n) {
    throw new CodexProError("Workspace root identity is unavailable.");
  }
  return `${stat.dev}:${stat.ino}:${stat.birthtimeNs}`;
}
function canonicalDirectoryIdentity(root: string): DirectoryIdentity {
  const before = directoryObjectIdentity(root);
  const canonical = fs.realpathSync.native(root);
  if (path.relative(root, canonical) !== "" || directoryObjectIdentity(root) !== before) {
    throw new CodexProError("Workspace root identity changed.");
  }
  return before;
}

/**
 * Stable directory-object identity hash for approval binding targets: sha256
 * over the dev/ino/birthtime triple, with the same realpath stability
 * double-check as workspace roots (symlinked or replaced directories are
 * refused). Re-verified at approval consumption.
 */
export function captureDirectoryIdentity(dirPath: string): string {
  assertUnlinkedApprovalAncestors(dirPath);
  const identity = canonicalDirectoryIdentity(dirPath);
  return createHash("sha256").update(identity).digest("hex");
}

/**
 * Stable native file-object identity hash for approval binding targets:
 * sha256 over the dev/ino/birthtime triple of a REGULAR file, so an
 * identical-content replacement (new filesystem object) is never mistaken
 * for the approved file. Symbolic links are refused; re-verified at
 * approval consumption alongside the content hash.
 */
// Approval pins must name ordinary native paths, not aliases through linked
// ancestors. This is narrower than ordinary guarded read access.
function assertUnlinkedApprovalAncestors(target: string): void {
  if (!isFullyQualifiedNativePath(target)) throw new CodexProError("Approval target identity requires a validated absolute native path.");
  let parent = path.dirname(path.resolve(target));
  for (;;) {
    const info = fs.lstatSync(parent);
    if (!info.isDirectory() || info.isSymbolicLink()) throw new CodexProError("Approval target identity is unavailable through a linked or non-directory ancestor.");
    const next = path.dirname(parent);
    if (next === parent) break;
    parent = next;
  }
}

export function captureFileObjectIdentity(filePath: string): string {
  assertUnlinkedApprovalAncestors(filePath);
  const stat = fs.lstatSync(filePath, { bigint: true });
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1n || stat.ino === 0n) {
    throw new CodexProError("File object identity is unavailable for approval binding.");
  }
  const canonical = fs.realpathSync.native(filePath);
  const after = fs.lstatSync(filePath, { bigint: true });
  if (path.relative(path.resolve(filePath), canonical) !== "" || !after.isFile() ||
      after.isSymbolicLink() || after.nlink !== 1n || after.dev !== stat.dev ||
      after.ino !== stat.ino || after.birthtimeNs !== stat.birthtimeNs) {
    throw new CodexProError("File object identity changed or resolves through a linked path.");
  }
  assertUnlinkedApprovalAncestors(filePath);
  return createHash("sha256").update(`${stat.dev}:${stat.ino}:${stat.birthtimeNs}`).digest("hex");
}
function rootIdentityError(): CodexProError {
  return new CodexProError("Workspace root identity is no longer valid. Review the local project configuration before reopening.");
}
function assertBoundWorkspaceRoot(workspace: Workspace): void {
  const expected = workspaceRootIdentities.get(workspace);
  if (expected === undefined) return; // Internally reconstructed workers have their own identity/ownership checks.
  try {
    if (directoryObjectIdentity(workspace.root) === expected) return;
  } catch { /* unavailable identity is not a match */ }
  throw rootIdentityError();
}

// Validate the supplied value before normalizing. Persisted paths must never
// acquire meaning from the worker's current directory or current drive.
export function validateAbsoluteWorkspaceRoot(value: unknown): string {
  if (!isFullyQualifiedNativePath(value)) throw new CodexProError("Invalid workspace root: provide a fully qualified native directory path.");
  return path.resolve(value);
}

// A non-secret digest binds durable records to the directory object without
// changing path-derived lookup IDs or exporting raw filesystem identifiers.
export function captureWorkspaceRootIdentity(workspace: Pick<Workspace, "root">): string {
  const root = validateAbsoluteWorkspaceRoot(workspace.root);
  const current = canonicalDirectoryIdentity(root);
  const expected = workspaceRootIdentities.get(workspace as Workspace);
  if (expected !== undefined && expected !== current) throw rootIdentityError();
  return createHash("sha256").update(current).digest("hex");
}
export function assertWorkspaceRootIdentity(workspace: Pick<Workspace, "root">, expected: unknown): void {
  if (typeof expected !== "string" || !/^[a-f0-9]{64}$/.test(expected)) {
    throw new CodexProError("Workspace root identity evidence is missing or invalid. Start a new operation after reviewing the workspace.");
  }
  try {
    if (captureWorkspaceRootIdentity(workspace) === expected) return;
  } catch { /* missing or replaced directory is not a match */ }
  throw rootIdentityError();
}
export function workspaceRootIdentityMatch(workspace: Pick<Workspace, "root">, expected: unknown): boolean | null {
  if (typeof expected !== "string" || !/^[a-f0-9]{64}$/.test(expected)) return null;
  try { return captureWorkspaceRootIdentity(workspace) === expected; }
  catch { return null; }
}
export function bindWorkspaceRootIdentity(workspace: Workspace, expected: unknown): Workspace {
  assertWorkspaceRootIdentity(workspace, expected);
  const identity = canonicalDirectoryIdentity(workspace.root);
  if (createHash("sha256").update(identity).digest("hex") !== expected) throw rootIdentityError();
  workspaceRootIdentities.set(workspace, identity);
  return workspace;
}

export class WorkspaceRegistry {
  private readonly workspaces = new Map<string, Workspace>();
  private readonly roots = new Map<string, DirectoryIdentity | null>();

  constructor(configuredRoots: readonly string[] = []) {
    this.rememberConfiguredRoots(configuredRoots);
  }

  private rootKey(root: string): string {
    const normalized = path.normalize(root);
    return process.platform === "win32" ? normalized.toLowerCase() : normalized;
  }

  rememberConfiguredRoots(roots: readonly string[]): void {
    for (const root of roots) {
      const key = this.rootKey(root);
      if (this.roots.has(key)) continue;
      // A missing/unverifiable grant must not silently bind to a later object.
      try { this.roots.set(key, canonicalDirectoryIdentity(root)); }
      catch { this.roots.set(key, null); }
    }
  }

  assertRootIdentity(root: string): DirectoryIdentity {
    const key = this.rootKey(root);
    let current: DirectoryIdentity;
    try { current = canonicalDirectoryIdentity(root); }
    catch { throw rootIdentityError(); }
    if (this.roots.has(key) && this.roots.get(key) !== current) throw rootIdentityError();
    if (!this.roots.has(key)) this.roots.set(key, current);
    return current;
  }

  findByRoot(root: string): Workspace | undefined {
    return [...this.workspaces.values()].find((workspace) => path.relative(workspace.root, root) === "");
  }

  get(id: string): Workspace | undefined {
    return this.workspaces.get(id);
  }

  register(workspace: Workspace): Workspace {
    const identity = this.assertRootIdentity(workspace.root);
    const existing = this.workspaces.get(workspace.id);
    if (existing) {
      if (path.relative(existing.root, workspace.root) !== "") throw rootIdentityError();
      assertBoundWorkspaceRoot(existing);
      return existing;
    }
    workspaceRootIdentities.set(workspace, identity);
    this.workspaces.set(workspace.id, workspace);
    return workspace;
  }
}

export class CodexProError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CodexProError";
  }
}

// Where a restriction comes from. A denial names its origin so a caller can
// tell an operator capability gate, a repository policy, a CodexPro protection
// or the operating system apart without guessing from prose.
export type RestrictionOrigin =
  | "codexpro_access_profile"
  | "operator_capability_setting"
  | "workspace_policy"
  | "protected_path"
  | "protected_operation"
  | "authorization_required"
  | "invalid_request"
  | "os_permission";
export function restricted(message: string, origin: RestrictionOrigin): CodexProError {
  return new CodexProError(`${message} [restriction origin: ${origin}]`);
}
export function restrictionOrigin(error: unknown): RestrictionOrigin | undefined {
  const match = error instanceof Error ? error.message.match(/\[restriction origin: ([a-z_]+)\]$/) : null;
  return match ? match[1] as RestrictionOrigin : undefined;
}

export function isSubpath(child: string, parent: string): boolean {
  const relative = path.relative(parent, child);
  return relative === "" || (relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
}

// Keep native filesystem identities and timestamps exact, including NTFS IDs
// wider than JavaScript's 53-bit safe integer range.
export function sameRegularFileSnapshot(a: fs.BigIntStats, b: fs.BigIntStats): boolean {
  return a.isFile() && b.isFile() && a.ino !== 0n && a.dev === b.dev && a.ino === b.ino &&
    a.nlink === b.nlink && a.birthtimeNs === b.birthtimeNs && a.size === b.size &&
    a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
}

// Windows device names, streams and trailing-dot/space aliases are not ordinary file paths.


export function normalizeRelPath(relPath: string): string {
  const normalized = relPath.split(path.sep).join("/");
  if (normalized === "") return ".";
  return normalized;
}

export function displayPath(absPath: string, root: string): string {
  const rel = path.relative(root, absPath) || ".";
  return normalizeRelPath(rel);
}

function workspaceIdForRoot(realRoot: string): string {
  return `ws_${createHash("sha256").update(realRoot).digest("hex").slice(0, 24)}`;
}

function maybeRealpath(existingPath: string): string | undefined {
  try {
    return fs.realpathSync.native(existingPath);
  } catch {
    return undefined;
  }
}

function closestExistingParent(absPath: string): string {
  let current = path.resolve(absPath);
  for (;;) {
    try { fs.lstatSync(current); break; }
    catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return current;
}

function protectedRuntimePaths(config: CodexProConfig, ownGoalWorktree = false): string[] {
  // Capture the operator state home at launch; detached workers sanitize the environment.
  const home = config.stateHome ?? path.resolve(expandHome(process.env.CODEXPRO_HOME || path.join(os.homedir(), ".codexpro")));
  return [config.codexDir, config.operationDir, config.checkpointDir, config.activityDir,
    config.projectTrustDir, ...(ownGoalWorktree ? [] : [config.goalDir]), config.jobDir, config.batchDir,
    ...["profiles", "runtime", "secrets", "hooks", "bin", "user-preferences.json"].map(name => path.join(home, name))].map(dir => path.resolve(dir));
}

function isProtectedRuntimePath(config: CodexProConfig, target: string, canonical = false, ownGoalWorktree = false, workspaceRoot?: string): boolean {
  // D-046: the Codex CLI home is user-owned data of another tool, so a
  // workspace root inside it (the directory itself included) is exempt from
  // the protected-runtime refusal. A broader root that merely contains it —
  // the home directory, for example — still protects every path inside.
  const codexOwned = workspaceRoot !== undefined && isSubpath(workspaceRoot, path.resolve(config.codexDir));
  return protectedRuntimePaths(config, ownGoalWorktree).some(dir => {
    if (codexOwned && dir === path.resolve(config.codexDir)) return false;
    if (isSubpath(target, dir)) return true;
    const real = canonical ? maybeRealpath(dir) : undefined;
    return real !== undefined && isSubpath(target, real);
  });
}

// Treat a policy-bearing directory as its own workspace boundary. Broad host
// scope never grants authority to discard a parent's policy by opening a child.
function policyBoundary(root: string, target: string, includeRoot = false): string | undefined {
  let current = target;
  while (isSubpath(current, root) && (includeRoot || path.relative(current, root) !== "")) {
    try { fs.lstatSync(path.join(current, WORKSPACE_POLICY_FILE)); return current; }
    catch (error) {
      if (!["ENOENT", "ENOTDIR"].includes((error as NodeJS.ErrnoException).code ?? "")) return current;
    }
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return undefined;
}
function crossesPolicyBoundary(root: string, target: string, includeRoot = false): boolean {
  return policyBoundary(root, target, includeRoot) !== undefined;
}

export class WorkspaceManager {
  private readonly workspaces = new Map<string, Workspace>();
  private selectedWorkspaceId?: string;
  private pendingSelection?: symbol;

  constructor(
    private readonly config: CodexProConfig,
    private readonly registry = new WorkspaceRegistry(),
    private readonly onOpen?: (workspace: Workspace) => void
  ) {
    this.registry.rememberConfiguredRoots(config.allowedRoots);
  }

  defaultWorkspace(): Workspace {
    const existing = [...this.workspaces.values()].find((workspace) => workspace.root === this.config.defaultRoot);
    if (existing) {
      this.validateKnownWorkspace(existing);
      return existing;
    }
    return this.openWorkspace(this.config.defaultRoot, { select: false });
  }

  selectDefaultWorkspace(): Workspace {
    const workspace = this.defaultWorkspace();
    this.pendingSelection = undefined;
    this.selectedWorkspaceId = workspace.id;
    return workspace;
  }

  beginSelection(): symbol {
    return this.pendingSelection = Symbol("workspace selection");
  }

  commitSelection(workspace: Workspace, ticket: symbol): { applied: boolean; selectedWorkspaceId: string | null } {
    this.validateKnownWorkspace(workspace);
    const applied = this.pendingSelection === ticket;
    if (applied) {
      this.selectedWorkspaceId = workspace.id;
      this.pendingSelection = undefined;
    }
    return { applied, selectedWorkspaceId: this.selectedWorkspaceId ?? null };
  }

  currentSelectionId(): string | null {
    return this.selectedWorkspaceId ?? null;
  }

  private assertAllowedRoot(realRoot: string): void {
    const allowed = this.config.allowedRoots.filter(allowedRoot => this.config.accessProfile === "full"
      ? path.relative(allowedRoot, realRoot) === ""
      : isSubpath(realRoot, allowedRoot));
    if (!allowed.length && this.config.accessProfile === "full") throw restricted("Full access requires an explicitly configured workspace root. Read subdirectories through the existing workspace; additional projects must be authorized locally.", "codexpro_access_profile");
    if (!allowed.length) throw restricted(`Workspace root is outside allowed roots: ${realRoot}\nAllowed roots:\n${this.config.allowedRoots.map((r) => `- ${r}`).join("\n")}`, "codexpro_access_profile");
    // Broad grants must also retain their original directory/volume identity.
    for (const grant of allowed) {
      if (path.relative(grant, realRoot) !== "") this.registry.assertRootIdentity(grant);
    }
    if (isProtectedRuntimePath(this.config, realRoot, true, false, realRoot)) {
      throw restricted("Protected runtime state cannot be selected as a workspace root.", "protected_path");
    }
    if (this.config.accessProfile === "unrestricted") {
      const volume = path.parse(realRoot).root;
      const scopeGuard = new PathGuard(this.config);
      if (scopeGuard.isBlockedRelativePath(displayPath(realRoot, volume)) ||
          this.config.allowedRoots.some(scope => isSubpath(realRoot, scope) && scopeGuard.isBlockedRelativePath(displayPath(realRoot, scope)))) {
        throw restricted("Protected directory cannot be selected as a host workspace.", "protected_path");
      }
      if (path.relative(volume, realRoot) !== "" && crossesPolicyBoundary(volume, path.dirname(realRoot), true)) {
        throw restricted("Select the governing policy workspace rather than a descendant.", "workspace_policy");
      }
    }
  }

  private validateKnownWorkspace(workspace: Workspace): void {
    this.assertAllowedRoot(workspace.root);
    this.registry.assertRootIdentity(workspace.root);
    assertBoundWorkspaceRoot(workspace);
  }

  openWorkspace(rootInput?: string, options: { select?: boolean } = {}): Workspace {
    if (rootInput !== undefined && (typeof rootInput !== "string" || !rootInput.trim())) {
      throw new CodexProError("Invalid workspace root: provide a nonempty path or omit root for the default workspace.");
    }
    const requested = rootInput === undefined ? this.config.defaultRoot : expandHome(rootInput);
    const resolved = validateAbsoluteWorkspaceRoot(requested);
    const configured = this.config.allowedRoots.find(root => path.relative(root, resolved) === "");
    if (configured) this.registry.assertRootIdentity(configured);
    if (!fs.existsSync(resolved)) {
      throw new CodexProError(`Workspace root does not exist: ${resolved}`);
    }
    const stat = fs.statSync(resolved);
    if (!stat.isDirectory()) {
      throw new CodexProError(`Workspace root is not a directory: ${resolved}`);
    }
    const realRoot = fs.realpathSync.native(resolved);
    this.assertAllowedRoot(realRoot);
    this.registry.assertRootIdentity(realRoot);

    const existing = this.registry.findByRoot(realRoot);
    if (existing) {
      this.onOpen?.(existing);
      this.workspaces.set(existing.id, existing);
      if (options.select !== false) {
        this.pendingSelection = undefined;
        this.selectedWorkspaceId = existing.id;
      }
      return existing;
    }

    const id = workspaceIdForRoot(realRoot);
    const candidate = { id, root: realRoot, openedAt: new Date().toISOString() };
    this.onOpen?.(candidate);
    const workspace = this.registry.register(candidate);
    this.workspaces.set(id, workspace);
    if (options.select !== false) {
      this.pendingSelection = undefined;
      this.selectedWorkspaceId = id;
    }
    return workspace;
  }

  getWorkspace(id?: string): Workspace {
    if (id === undefined) {
      if (this.selectedWorkspaceId) {
        const selected = this.workspaces.get(this.selectedWorkspaceId);
        if (selected) {
          this.validateKnownWorkspace(selected);
          return selected;
        }
      }
      const workspace = this.defaultWorkspace();
      this.selectedWorkspaceId = workspace.id;
      return workspace;
    }
    if (typeof id !== "string" || !id.trim()) {
      throw new CodexProError("Invalid workspace_id: provide a nonempty workspace ID or omit it for the selected workspace.");
    }
    const workspace = this.workspaces.get(id) ?? this.registry.get(id);
    if (workspace) {
      this.validateKnownWorkspace(workspace);
      if (!this.workspaces.has(id)) this.onOpen?.(workspace);
      this.workspaces.set(id, workspace);
    }
    if (!workspace) {
      const configuredRoot = this.config.allowedRoots.find((allowedRoot) => workspaceIdForRoot(allowedRoot) === id);
      if (configuredRoot) return this.openWorkspace(configuredRoot, { select: false });
    }
    if (!workspace) {
      throw new CodexProError(`Unknown workspace_id: ${id}. Call open_workspace first.`);
    }
    return workspace;
  }

  private configuredRootAvailability(root: string): "accessible" | "missing" | "inaccessible" | "not_directory" | "identity_changed" | "blocked" {
    try {
      const real = fs.realpathSync.native(root);
      if (path.relative(root, real) !== "") return "identity_changed";
      if (!fs.statSync(real).isDirectory()) return "not_directory";
      try { this.registry.assertRootIdentity(root); }
      catch { return "identity_changed"; }
      this.assertAllowedRoot(real);
      fs.accessSync(real, fs.constants.R_OK | fs.constants.X_OK);
      return "accessible";
    } catch (error) {
      if (error instanceof CodexProError) return "blocked";
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "ENOENT") return "missing";
      if (code === "ENOTDIR") return "not_directory";
      return "inaccessible";
    }
  }

  listConfiguredRoots() {
    return this.config.allowedRoots.map(root => {
      const opened = [...this.workspaces.values()].find(workspace => path.relative(root, workspace.root) === "");
      const launchRoot = path.relative(root, this.config.defaultRoot) === "";
      const kind = path.relative(root, path.parse(root).root) === "" ? "volume" :
        this.config.accessProfile === "unrestricted" && !launchRoot ? "host_scope" : "project";
      return {
        root, name: path.basename(root) || root, kind,
        availability: this.configuredRootAvailability(root),
        launch_root: launchRoot,
        opened: Boolean(opened),
        selected: Boolean(opened && opened.id === this.selectedWorkspaceId),
        ...(opened ? { workspace_id: opened.id } : {})
      };
    });
  }

  // Reuse configured-root probes, and bound extra descendant checks. This
  // inventory never searches directories or treats an unchecked entry as valid.
  listOpenedRootStatus(configured: ReturnType<WorkspaceManager["listConfiguredRoots"]>) {
    const availability = new Map(configured.map(entry => [entry.root, entry.availability]));
    const opened = this.listWorkspaces();
    const selected = opened.find(workspace => workspace.id === this.selectedWorkspaceId);
    const priority = selected ? [selected, ...opened.filter(workspace => workspace !== selected)] : opened;
    let remaining = 64;
    for (const workspace of priority) {
      if (!availability.has(workspace.root) && remaining > 0) {
        remaining--;
        availability.set(workspace.root, this.configuredRootAvailability(workspace.root));
      }
    }
    return opened.map(workspace => ({ ...workspace, availability: availability.get(workspace.root) ?? "unchecked" as const }));
  }

  openWorkspaceByName(name: string, options: { select?: boolean } = {}): Workspace {
    if (typeof name !== "string" || !name.trim() || path.basename(name) !== name || name === "." || name === ".." || name.includes("\\") || name.includes("\0")) {
      throw new CodexProError("Invalid project name: use the exact configured directory name or supply an absolute root.");
    }
    const key = (value: string) => process.platform === "win32" ? value.toLowerCase() : value;
    const matches = this.config.allowedRoots.filter(root => path.basename(root) && key(path.basename(root)) === key(name));
    if (!matches.length) throw new CodexProError("No currently authorized project matches that name. Use list_workspaces or supply an authorized root.");
    if (matches.length !== 1) throw new CodexProError("Ambiguous configured project name. Select an exact root: " + matches.join(", "));
    const root = matches[0];
    if (this.configuredRootAvailability(root) !== "accessible") throw new CodexProError("Configured project is unavailable or its canonical identity changed. Review local settings.");
    return this.openWorkspace(root, options);
  }

  listWorkspaces(): Workspace[] {
    return [...this.workspaces.values()];
  }

  // Unrestricted only: an explicit absolute path outside the given workspace is
  // governed by the authorized scope root that contains it. That root is opened
  // like any other workspace, so identity, protected-path and checkpoint checks
  // are identical to a selected project and no unrelated project policy,
  // identity or ownership is inherited. Other profiles and relative paths keep
  // the selected workspace.
  hostWorkspaceFor(workspace: Workspace, inputPath: string): Workspace | undefined {
    if (this.config.accessProfile !== "unrestricted") return undefined;
    const expanded = expandHome(inputPath || "");
    if (!path.isAbsolute(expanded)) return undefined;
    const target = path.resolve(expanded);
    if (isSubpath(target, workspace.root)) return undefined;
    const scope = this.config.allowedRoots.find(root => isSubpath(target, root));
    if (!scope) {
      throw restricted(`Path is outside the authorized host scope: ${inputPath}. Authorized scope roots:\n${this.config.allowedRoots.map(r => `- ${r}`).join("\n")}`, "codexpro_access_profile");
    }
    const host = this.openWorkspace(scope, { select: false });
    // A directory with its own policy is addressed through that policy, never around it.
    // A policy on the scope root itself governs it too: never route host paths
    // around a workspace policy that sits at any level of the target chain.
    const boundary = policyBoundary(scope, target, true) ?? policyBoundary(scope, closestExistingParent(target), true);
    if (boundary !== undefined) {
      throw restricted(`Path is inside a directory with its own workspace policy: ${boundary}. Call open_workspace with that directory so its policy applies.`, "workspace_policy");
    }
    hostScopedWorkspaces.add(host);
    return host;
  }

  currentWorkspaceId(): string {
    return this.getWorkspace().id;
  }
}

// A scope root opened to govern host paths. Its results are labelled with
// absolute paths: a path relative to a volume root would not round-trip through
// the selected project.
const hostScopedWorkspaces = new WeakSet<Workspace>();
export function isHostScopedWorkspace(workspace: Workspace): boolean {
  return hostScopedWorkspaces.has(workspace);
}

export class PathGuard {
  private blockedPatternKey = "";
  private blockedPatterns: Array<{ full: Minimatch; basename: Minimatch }> = [];
  constructor(
    private readonly config: CodexProConfig,
    private readonly configForWorkspace?: (workspace: Workspace) => CodexProConfig,
    // Only the internal detached Goal executor may supply its verified, exact worktree.
    private readonly ownedGoalIsolationRoot?: string
  ) {}

  private isProtectedRuntimePath(config: CodexProConfig, workspace: Workspace, target: string, canonical = false): boolean {
    const owned = this.ownedGoalIsolationRoot !== undefined && path.relative(workspace.root, this.ownedGoalIsolationRoot) === "" && isSubpath(target, this.ownedGoalIsolationRoot);
    return isProtectedRuntimePath(config, target, canonical, owned, workspace.root);
  }

  private effectiveConfig(workspace?: Workspace): CodexProConfig {
    return workspace && this.configForWorkspace ? this.configForWorkspace(workspace) : this.config;
  }

  isBlockedRelativePath(relPath: string, workspace?: Workspace): boolean {
    const rel = normalizeRelPath(relPath).replace(/^\.\//, "");
    if (!rel || rel === ".") return false;
    const nocase = process.platform === "win32";
    const effective = this.effectiveConfig(workspace);
    const relativeCandidates = [rel];
    if (workspace && effective.accessProfile === "unrestricted") {
      const target = path.resolve(workspace.root, rel);
      for (const scope of this.config.allowedRoots) {
        if (isSubpath(target, scope)) relativeCandidates.push(displayPath(target, scope));
      }
    }
    const matchPaths = [...new Set(nocase ? relativeCandidates.flatMap(candidate => [candidate, candidate.split("/").map(segment => segment.split(":", 1)[0]).join("/")]) : relativeCandidates)];
    if (workspace) {
      const target = path.resolve(workspace.root, rel);
      // Custom runtime directories must not become readable just because Full exposes
      // the generated directory containing them, or because a broader root contains
      // them. The canonical target is checked again by resolve(), including for an
      // in-workspace symlink alias.
      if (this.isProtectedRuntimePath(effective, workspace, target)) return true;
      if (effective.accessProfile === "unrestricted" && crossesPolicyBoundary(workspace.root,target)) return true;
    }
    const globs = effective.blockedGlobs;
    const key = JSON.stringify(globs);
    if (key !== this.blockedPatternKey) {
      this.blockedPatterns = globs.map(glob => ({
        full: new Minimatch(glob, { dot: true, nocase, matchBase: false }),
        basename: new Minimatch(glob, { dot: true, nocase, matchBase: true })
      }));
      this.blockedPatternKey = key;
    }
    // A blocked directory is blocked as a whole, including its descendants.
    return matchPaths.some(candidate => {
      const components = candidate.split("/");
      let prefix = "";
      for (const component of components) {
        prefix = prefix ? prefix + "/" + component : component;
        if (this.blockedPatterns.some(({ full, basename }) => full.match(prefix) || basename.match(component))) return true;
      }
      return false;
    });
  }

  assertNotBlocked(relPath: string, workspace?: Workspace): void {
    if (this.isBlockedRelativePath(relPath, workspace)) {
      throw restricted(`Path is blocked by safety rules: ${relPath}`, "protected_path");
    }
  }

  // Preserve ordinary in-place edits only when every inode alias is accounted
  // for in the same canonical directory and passes the workspace policy.
  private assertVerifiedHardlinks(workspace: Workspace, absPath: string, inputPath: string): void {
    const denied = () => restricted(`Refusing access through an unverified or blocked hardlink alias: ${inputPath}`, "protected_path");
    try {
      const target = fs.realpathSync.native(absPath);
      const initial = fs.lstatSync(target, { bigint: true });
      const parent = path.dirname(target);
      if (!initial.isFile() || initial.ino === 0n || !isSubpath(parent, workspace.root)) throw denied();
      const deadline = performance.now() + 1000;
      const dir = fs.opendirSync(parent);
      let seen = 0;
      let matched = 0n;
      try {
        for (let entry = dir.readSync(); entry; entry = dir.readSync()) {
          if (++seen > 4096 || performance.now() > deadline) throw denied();
          if (!entry.isFile()) continue;
          const alias = path.join(parent, entry.name);
          const info = fs.lstatSync(alias, { bigint: true });
          if (!info.isFile() || info.dev !== initial.dev || info.ino !== initial.ino || info.birthtimeNs !== initial.birthtimeNs) continue;
          if (info.nlink !== initial.nlink || this.isBlockedRelativePath(displayPath(alias, workspace.root), workspace) ||
              (process.platform === "win32" && unsafeWindowsPathComponent(entry.name))) throw denied();
          matched++;
          if (matched === initial.nlink) break;
        }
      } finally {
        dir.closeSync();
      }
      const final = fs.lstatSync(absPath, { bigint: true });
      if (matched !== initial.nlink || !final.isFile() || final.dev !== initial.dev ||
          final.ino !== initial.ino || final.birthtimeNs !== initial.birthtimeNs || final.nlink !== initial.nlink) throw denied();
    } catch {
      throw denied();
    }
  }

  resolve(workspace: Workspace, inputPath = ".", options: { forWrite?: boolean } = {}): { absPath: string; relPath: string } {
    assertBoundWorkspaceRoot(workspace);
    const expanded = expandHome(inputPath || ".");
    const candidate = path.isAbsolute(expanded) ? expanded : path.join(workspace.root, expanded);
    let absPath = path.resolve(candidate);
    let relPath = displayPath(absPath, workspace.root);
    if (process.platform === "win32" && relPath.split("/").some(segment =>
      segment !== "." && segment !== ".." && unsafeWindowsPathComponent(segment))) {
      throw restricted(`Path is blocked by safety rules (unsafe Windows path component or alias): ${inputPath}`, "protected_path");
    }
    const realTarget = maybeRealpath(absPath);

    if (!isSubpath(absPath, workspace.root)) {
      if (realTarget && isSubpath(realTarget, workspace.root)) {
        absPath = realTarget;
        relPath = displayPath(realTarget, workspace.root);
      } else if (options.forWrite) {
        const parent = closestExistingParent(path.dirname(absPath));
        const realParent = maybeRealpath(parent);
        if (!realParent || !isSubpath(realParent, workspace.root)) {
          throw restricted(`Path escapes workspace root: ${inputPath}`, "codexpro_access_profile");
        }
        absPath = path.resolve(realParent, path.relative(parent, absPath));
        relPath = displayPath(absPath, workspace.root);
      } else {
        throw restricted(`Path escapes workspace root: ${inputPath}`, "codexpro_access_profile");
      }
    }

    this.assertNotBlocked(relPath, workspace);
    const effective = this.effectiveConfig(workspace);
    if (this.isProtectedRuntimePath(effective, workspace, absPath, true) ||
        (realTarget && this.isProtectedRuntimePath(effective, workspace, realTarget, true))) {
      throw restricted(`Path is blocked by safety rules (protected runtime state): ${inputPath}`, "protected_path");
    }

    if (realTarget) {
      if (!isSubpath(realTarget, workspace.root)) {
        throw restricted(`Path resolves outside workspace root through a symlink: ${inputPath}`, "protected_path");
      }
      const realRel = displayPath(realTarget, workspace.root);
      this.assertNotBlocked(realRel, workspace);
      if (!options.forWrite) {
        const info = fs.lstatSync(realTarget);
        if (!info.isDirectory() && !info.isFile()) throw restricted(`Refusing non-regular filesystem entry: ${inputPath}`, "protected_path");
        if (info.isFile() && info.nlink > 1) this.assertVerifiedHardlinks(workspace, realTarget, inputPath);
      }
    }

    if (options.forWrite) {
      try {
        const info = fs.lstatSync(absPath);
        if (info.isSymbolicLink()) {
          throw restricted(`Refusing to write through a symlink: ${inputPath}`, "protected_path");
        }
        if (info.isFile() && info.nlink > 1) {
          this.assertVerifiedHardlinks(workspace, absPath, inputPath);
        }
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
      const parent = closestExistingParent(path.dirname(absPath));
      const realParent = maybeRealpath(parent);
      if (!realParent) throw restricted(`Unable to verify write parent: ${inputPath}`, "protected_path");
      // The root itself is already validated as a workspace boundary; its parent
      // is definitionally outside and needs no further verification.
      if (!isSubpath(realParent, workspace.root) && path.relative(absPath, workspace.root) !== "") {
        throw restricted(`Write path resolves through a parent outside the workspace: ${inputPath}`, "codexpro_access_profile");
      }
      if (realParent) {
        const realParentRel = displayPath(realParent, workspace.root);
        this.assertNotBlocked(realParentRel, workspace);
        if (this.isProtectedRuntimePath(effective, workspace, realParent, true)) {
          throw restricted(`Write path resolves through protected runtime state: ${inputPath}`, "protected_path");
        }
      }
    }

    return { absPath, relPath: hostScopedWorkspaces.has(workspace) ? absPath : relPath };
  }

  async assertTextFile(absPath: string, maxBytes: number): Promise<void> {
    const stat = await fsp.stat(absPath);
    if (!stat.isFile()) {
      throw new CodexProError(`Not a file: ${absPath}`);
    }
    if (stat.size > maxBytes) {
      throw new CodexProError(`File is too large (${stat.size} bytes). Limit: ${maxBytes} bytes.`);
    }
    if (stat.size === 0) return;
    const handle = await fsp.open(absPath, "r");
    try {
      const sample = Buffer.alloc(Math.min(64 * 1024, stat.size));
      let offset = 0;
      while (offset < stat.size) {
        const { bytesRead } = await handle.read(sample, 0, sample.length, offset);
        if (bytesRead === 0) break;
        if (sample.subarray(0, bytesRead).includes(0)) {
          throw new CodexProError("Refusing to read binary file.");
        }
        offset += bytesRead;
      }
    } finally {
      await handle.close();
    }
  }
}

export function userHome(): string {
  return os.homedir();
}
