import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import fsp from "node:fs/promises";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { isFullyQualifiedNativePath } from "../scripts/native-path.mjs";
import { assertStateRecordKey, readStateJson, withStateRecordLock, writeStateJsonAtomic } from "./stateRecord.js";
import { assertWorkspaceRootIdentity, captureDirectoryIdentity, captureFileObjectIdentity } from "./guard.js";
import { MAX_BASH_COMMAND_UTF16 } from "./fullAccessSafety.js";
import { redactSensitiveText } from "./redact.js";

// Pending command approvals for classified RequireApproval verdicts. Each
// approval is one atomic state record under the CodexPro state home
// `approvals/` directory, bound fail-closed to the exact command (by sha256),
// the bound tool type, the canonical execution cwd, the normalized execution
// arguments (by digest), the pinned filesystem target identities, the
// workspace root plus its filesystem identity hash, and the effective policy
// fingerprint. Consumption is one-time and independently requires the
// operator's affirmative decision marker, the full binding match, and live
// target re-verification inside the same record lock; a target changed since
// approval voids the record. The resolved log keeps the outcome
// (approved / denied / expired) plus an optional voidReason, so replay is
// impossible. The confirmation credential (per-approval 128-bit token) is
// delivered to the private local launcher inbox or standalone console, never
// in model-visible tool output. The local loopback confirmation server is the fallback for
// hosts without in-band input_required support and reuses the local operator
// authorization pattern (loopback-only listener, per-approval secret in the
// URL path, strict origin/host checks) from the local project settings editor.

export type CommandApprovalDialect = "sh" | "ps" | "cmd";
export type CommandApprovalTool = "bash" | "start_workspace_process";
export type ApprovalOutcome = "approved" | "denied" | "expired";
export type ApprovalDecision = "approved" | "denied" | "expired";

/** One bound target identity: canonical path, observed kind, and content/object pins. */
export interface CommandApprovalTargetChild {
  name: string;
  directory: boolean;
  sizeBytes: number | null;
}
export interface CommandApprovalTarget {
  path: string;
  kind: "file" | "directory" | "absent";
  /** Directory-object identity hash (dev/ino/birthtime) for directory targets; null otherwise. */
  identity: string | null;
  /** Full content hash for regular files within the hashing bound; null otherwise. */
  sha256: string | null;
  /** File size at approval time. */
  sizeBytes: number | null;
  /**
   * Depth-1 material snapshot of a consequential directory target (bounded at
   * 64 entries: name, kind, file size); re-verified at consumption so member
   * changes, additions, removals or size changes void the approval. Absent
   * for non-consequential pins.
   */
  children?: CommandApprovalTargetChild[] | null;
}

export interface HookCommandApprovalRecord {
  /** State-record envelope version shared by all record kinds (src/stateRecord.ts); stays 1. */
  schemaVersion: 1;
  id: string;
  /** Record key binding: the workspace root identity hash, like receipt workspaceId. */
  workspaceId: string;
  kind: "hook-command-approval";
  /** Bound tool type; the approval never transfers across tools. */
  toolName: CommandApprovalTool;
  /** Canonical execution working directory; the approval never transfers across cwds. */
  cwd: string;
  /** sha256 over the stable JSON of the normalized execution arguments. */
  argumentsSha256: string;
  command: string;
  commandSha256: string;
  dialect: CommandApprovalDialect;
  /** Filesystem binding targets; re-verified against live state at consumption. */
  targets: CommandApprovalTarget[];
  /** Literal affected words shown on the confirmation page (paths, keys, service names). */
  affected: string[];
  workspaceRoot: string;
  workspaceRootIdentity: string;
  /** sha256 of the effective workspace policy document; null when no policy applies. */
  policySha256: string | null;
  /**
   * Digest of the effective execution context beyond targets (currently the
   * Git HEAD state for git_maintenance verdicts); null when nothing applies.
   * Validated against the live state at consumption.
   */
  contextSha256: string | null;
  /** Resolved shell runtime at approval time; the approval never transfers across runtimes. */
  runtimeName: string;
  /** Effective access profile at approval time; stale authority cannot transfer across profile changes. */
  accessProfile: string;
  /** Bound operation identity (derived from the idempotency key); the approval never serves a different operation. */
  operationId?: string;
  /** Bound requesting connection; the approval never serves a different connection. */
  connectionId?: string;
  category: string;
  reason: string;
  /**
   * Optional redacted double-check context (risk, reversibility, verify
   * checklist) composed from the classification at creation; bounded at 600
   * characters. Informational only — never part of the binding comparison.
   */
  riskContext?: string;
  /** Advisory categories carried by the classification (deduped, at most 8). */
  advisories?: string[];
  createdAt: string;
  expiresAt: string;
  confirmPath: string;
  /** Per-approval 128-bit secret; lives only in the pending record (0600) and is stripped on resolution. */
  confirmToken: string;
  /** Set by the loopback confirmation page when the operator decides there. */
  decision?: "approved";
  decidedAt?: string;
}

export interface ResolvedApprovalRecord extends Omit<HookCommandApprovalRecord, "confirmToken" | "confirmPath"> {
  outcome: ApprovalOutcome;
  resolvedAt: string;
  /** Why an approved binding was voided at consumption (e.g. target changed). */
  voidReason?: string;
}

export interface PendingHookCommandApproval {
  approvalId: string;
  expiresAt: string;
  confirmPath: string;
}

export interface CreateHookCommandApprovalInput {
  root: string;
  /** Workspace root identity hash from captureWorkspaceRootIdentity. */
  identity: string;
  /** Bound tool type; the approval never transfers across tools. */
  toolName: CommandApprovalTool;
  /** Canonical absolute execution working directory. */
  cwd: string;
  /** Normalized execution arguments; hashed into the binding, never stored raw. */
  executionArguments: CommandApprovalArguments;
  command: string;
  dialect: CommandApprovalDialect;
  /** Filesystem binding targets with observed kinds and content/object pins. */
  targets: CommandApprovalTarget[];
  /** Literal affected words shown on the confirmation page. */
  affected: string[];
  policySha256: string | null;
  /** Effective execution-context digest (e.g. Git HEAD state); null when nothing applies. */
  contextSha256: string | null;
  /** Resolved shell runtime; the approval never transfers across runtimes. */
  runtimeName: string;
  /** Effective access profile; stale authority cannot transfer across profile changes. */
  accessProfile: string;
  operationId?: string;
  /** Requesting connection identity (server-minted); the approval never serves a different connection. */
  connectionId?: string;
  /** 60_000-3_600_000 ms; default 600_000. */
  ttlMs?: number;
  category: string;
  reason: string;
  /** Redacted double-check context for the confirmation page; bounded at 600 characters. */
  riskContext?: string;
  /** Advisory categories shown beside the risk context (at most 8). */
  advisories?: string[];
}

/** Bounded normalized execution-argument values hashed into the binding. */
export type CommandApprovalArguments = Record<string, string | number | boolean | null>;

export interface AssertApprovalBinding {
  command: string;
  root: string;
  identity: string;
  policySha256: string | null;
  toolName: CommandApprovalTool;
  cwd: string;
  executionArguments: CommandApprovalArguments;
  targets: CommandApprovalTarget[];
  /** Live execution-context digest; compared against the record inside the lock. */
  contextSha256: string | null;
  /** Resolved shell runtime; compared against the record inside the lock. */
  runtimeName: string;
  /** Effective access profile; compared against the record inside the lock. */
  accessProfile: string;
  /** Presented operation identity; compared against the record inside the lock. */
  operationId?: string;
  /** Presented requesting-connection identity; compared against the record inside the lock. */
  connectionId?: string;
}

export interface ApprovalConfirmationServerHandle {
  approvalId: string;
  url: string;
  confirmPath: string;
  port: number;
  /** Settles when the operator decides, or "expired" when the server auto-closes. */
  decision: Promise<ApprovalDecision>;
  close(): void;
}

export interface ApprovalSweepResult {
  scanned: number;
  expired: number;
}

const DEFAULT_TTL_MS = 600_000;
const MIN_TTL_MS = 60_000;
const MAX_TTL_MS = 3_600_000;
const MAX_APPROVAL_RECORD_BYTES = 1_048_576;
const MAX_TARGET_LENGTH = 4096;
const MAX_BOUND_TARGETS = 16;
const MAX_AFFECTED = 16;
const MAX_TARGET_FULL_HASH_BYTES = 268_435_456;
const MAX_ARGUMENTS_JSON_BYTES = 2048;
const MAX_CATEGORY_LENGTH = 120;
const MAX_REASON_LENGTH = 2000;
const MAX_RISK_CONTEXT_LENGTH = 600;
const MAX_ADVISORY_CATEGORIES = 8;
const MAX_SWEEP_ENTRIES = 1024;
const MAX_STATUS_LIST_ENTRIES = 20;
const MAX_STATUS_COMMAND_CHARS = 500;
const MAX_STATUS_REASON_CHARS = 300;
const CONFIRMATION_BODY_LIMIT = 4096;
const CONFIRMATION_GRACE_MS = 60_000;
export const MAX_ACTIVE_APPROVAL_CONFIRMATIONS = 128;
const activeConfirmationIds = new Set<string>();
const APPROVAL_ID_PATTERN = /^appr_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HEX64_PATTERN = /^[a-f0-9]{64}$/;
const TOKEN_PATTERN = /^[0-9a-f]{32}$/;
const OPERATION_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const CONNECTION_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function approvalError(message: string): Error {
  return new Error(`Approval refused: ${message}`);
}

function isHex64(value: unknown): value is string {
  return typeof value === "string" && HEX64_PATTERN.test(value);
}

function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function sameHex(a: string, b: string): boolean {
  const left = Buffer.from(a, "utf8");
  const right = Buffer.from(b, "utf8");
  return left.length === right.length && timingSafeEqual(left, right);
}

function sameRoot(a: string, b: string): boolean {
  const left = path.resolve(a);
  const right = path.resolve(b);
  return process.platform === "win32"
    ? left.toLowerCase() === right.toLowerCase()
    : left === right;
}

function boundedText(value: unknown, max: number, label: string): string {
  if (typeof value !== "string" || !value.trim() || value.includes("\0")) {
    throw approvalError(`${label} is required.`);
  }
  const text = value.trim();
  if (text.length > max) throw approvalError(`${label} exceeds ${max} characters.`);
  return text;
}

// The classification reason is display-only text — never part of the binding
// comparison — so a legitimate compound reason that outgrows the bound is
// truncated with an explicit marker instead of refusing approval creation.
// The exact command text is shown on the page regardless; binding fields keep
// the fail-closed throw.
function boundedDisplayText(value: unknown, max: number, label: string): string {
  if (typeof value !== "string" || !value.trim() || value.includes("\0")) {
    throw approvalError(`${label} is required.`);
  }
  const text = value.trim();
  if (text.length <= max) return text;
  return text.slice(0, max - 14).trimEnd() + " … (truncated)";
}

// Execution arguments are hashed into the binding through a stable JSON
// encoding (sorted keys, no whitespace), so a retry with any changed timeout,
// session id or flag fails the binding and asks for a fresh approval.
function stableArgumentsJson(argumentsValue: CommandApprovalArguments): string {
  if (!argumentsValue || typeof argumentsValue !== "object" || Array.isArray(argumentsValue)) {
    throw approvalError("execution arguments must be an object.");
  }
  const keys = Object.keys(argumentsValue).sort();
  const stable: Record<string, unknown> = {};
  for (const key of keys) {
    const value = argumentsValue[key];
    if (value !== null && typeof value !== "string" && typeof value !== "number" && typeof value !== "boolean") {
      throw approvalError(`execution argument ${key} must be a string, number, boolean or null.`);
    }
    stable[key] = value;
  }
  const json = JSON.stringify(stable);
  if (json.length > MAX_ARGUMENTS_JSON_BYTES) throw approvalError("execution arguments exceed the binding bound.");
  return json;
}

function argumentsSha256Of(argumentsValue: CommandApprovalArguments): string {
  return sha256Hex(stableArgumentsJson(argumentsValue));
}

function validateArgumentsSha256(value: unknown): string {
  if (!isHex64(value)) throw approvalError("stored execution-argument digest must be a sha256 hex digest.");
  return value;
}

function validateExecutionLabel(value: unknown, label: string): string {
  const text = typeof value === "string" ? value.trim() : "";
  if (!text || text.length > 64 || !/^[A-Za-z0-9][A-Za-z0-9 ._ -]{0,63}$/.test(text)) {
    throw approvalError(`${label} must be a short runtime or profile identifier.`);
  }
  return text;
}
function validateContextSha256(value: unknown): string | null {
  if (value === null) return null;
  if (!isHex64(value)) throw approvalError("execution-context digest must be null or a sha256 hex digest.");
  return value;
}

// Full content pin for binding targets, captured through ONE stable file
// handle bounded at 256 MiB so large-file modification detection is complete
// rather than sampled: the handle's own stat (object identity + size) is
// verified before and after the read, so a concurrent replacement, swap or
// growth between stat and stream can never yield a digest for an object other
// than the one pinned. The caller refuses creation above the bound instead of
// under-binding silently.
export interface TargetFilePin { identity: string; sha256: string; sizeBytes: number; }
export async function captureTargetFilePin(filePath: string): Promise<TargetFilePin> {
  const expectedIdentity = captureFileObjectIdentity(filePath);
  const handle = await fsp.open(filePath, "r");
  try {
    const start = await handle.stat({ bigint: true });
    if (!start.isFile() || start.isSymbolicLink() || start.nlink !== 1n || start.ino === 0n) {
      throw approvalError(`target ${filePath} is not a plain regular file.`);
    }
    const identity = createHash("sha256").update(`${start.dev}:${start.ino}:${start.birthtimeNs}`).digest("hex");
    if (!sameHex(identity, expectedIdentity)) throw approvalError(`target ${filePath} changed before its approval pin could be captured.`);
    if (start.size > MAX_TARGET_FULL_HASH_BYTES) {
      throw approvalError(`target ${filePath} exceeds the ${MAX_TARGET_FULL_HASH_BYTES} byte approval binding bound; remove or split the target.`);
    }
    const hash = createHash("sha256");
    const buffer = Buffer.alloc(1024 * 1024);
    let offset = 0;
    const total = Number(start.size);
    while (offset < total) {
      const { bytesRead } = await handle.read(buffer, 0, Math.min(buffer.length, total - offset), offset);
      if (bytesRead <= 0) throw approvalError(`target ${filePath} shortened while its approval pin was being captured.`);
      hash.update(buffer.subarray(0, bytesRead));
      offset += bytesRead;
    }
    const end = await handle.stat({ bigint: true });
    if (!end.isFile() || end.nlink !== 1n || end.ino !== start.ino || end.dev !== start.dev ||
        end.birthtimeNs !== start.birthtimeNs || end.size !== start.size ||
        end.mtimeNs !== start.mtimeNs || end.ctimeNs !== start.ctimeNs ||
        !sameHex(captureFileObjectIdentity(filePath), identity)) {
      throw approvalError(`target ${filePath} changed while its approval pin was being captured; request a new approval.`);
    }
    return { identity, sha256: hash.digest("hex"), sizeBytes: total };
  } finally {
    await handle.close();
  }
}

// Binding targets match on the canonical path list: the record's own kind,
// identity and content pins are authoritative, and consumption re-verifies
// live state from them inside the lock (so a changed target voids the
// approval rather than silently re-matching a new approval request).
function sameTargetPath(recorded: CommandApprovalTarget, presented: CommandApprovalTarget): boolean {
  // A case-folded comparison cannot establish equivalence on all filesystems.
  // Keep the reviewed spelling exact; live native object checks remain separate.
  return path.resolve(recorded.path) === path.resolve(presented.path);
}

function validateBoundTargets(values: unknown): CommandApprovalTarget[] {
  if (!Array.isArray(values) || values.length === 0) {
    throw approvalError("at least one bound target identity is required.");
  }
  if (values.length > MAX_BOUND_TARGETS) throw approvalError(`at most ${MAX_BOUND_TARGETS} binding targets are allowed.`);
  const targets: CommandApprovalTarget[] = [];
  for (const raw of values) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw approvalError("malformed binding target.");
    const value = raw as Partial<CommandApprovalTarget>;
    if (!isFullyQualifiedNativePath(value.path ?? "") || (value.path ?? "").length > MAX_TARGET_LENGTH) {
      throw approvalError(`binding target must be a validated absolute native path: ${String(value.path).slice(0, 120)}`);
    }
    const targetPath = path.resolve(value.path as string);
    if (targets.some(existing => existing.path === targetPath)) {
      throw approvalError(`duplicate canonical binding target: ${targetPath}`);
    }
    if (value.kind !== "file" && value.kind !== "directory" && value.kind !== "absent") {
      throw approvalError("binding target kind must be file, directory or absent.");
    }
    if (value.identity !== null && value.identity !== undefined && !isHex64(value.identity)) {
      throw approvalError("binding target identity must be null or a sha256 hex digest.");
    }
    if ((value.kind === "file" || value.kind === "directory") && (value.identity === null || value.identity === undefined)) {
      throw approvalError(`${value.kind === "file" ? "file" : "directory"} binding targets must carry a native object identity hash.`);
    }
    if (value.sha256 !== null && value.sha256 !== undefined && !isHex64(value.sha256)) {
      throw approvalError("binding target digest must be null or a sha256 hex digest.");
    }
    if (value.sizeBytes !== null && value.sizeBytes !== undefined &&
        (typeof value.sizeBytes !== "number" || !Number.isInteger(value.sizeBytes) || value.sizeBytes < 0)) {
      throw approvalError("binding target size must be null or a non-negative integer.");
    }
    let children: CommandApprovalTargetChild[] | null = null;
    if (value.children !== null && value.children !== undefined) {
      if (!Array.isArray(value.children) || value.children.length > 64) throw approvalError("binding target children must be a bounded list of at most 64 entries.");
      children = value.children.map(child => {
        if (!child || typeof child !== "object") throw approvalError("malformed binding target child.");
        const name = typeof child.name === "string" ? child.name : "";
        if (!name || name.length > 512 || /[\/]/.test(name) || name === "." || name === "..") throw approvalError("binding target child names must be plain entry names.");
        if (typeof child.directory !== "boolean") throw approvalError("binding target child kind must be a boolean.");
        const size = child.sizeBytes;
        if (size !== null && (typeof size !== "number" || !Number.isInteger(size) || size < 0)) throw approvalError("binding target child size must be null or a non-negative integer.");
        return { name, directory: child.directory, sizeBytes: size ?? null };
      });
    }
    targets.push({
      path: targetPath,
      kind: value.kind,
      identity: value.identity ?? null,
      sha256: value.sha256 ?? null,
      sizeBytes: value.sizeBytes ?? null,
      ...(children !== null ? { children } : {})
    });
  }
  return targets;
}

function validateAffected(values: unknown): string[] {
  if (!Array.isArray(values) || values.length === 0) throw approvalError("at least one affected entry is required.");
  if (values.length > MAX_AFFECTED) throw approvalError(`at most ${MAX_AFFECTED} affected entries are allowed.`);
  return values.map(value => boundedText(value, MAX_TARGET_LENGTH, "affected entry"));
}

// One approvals tree per OS user, resolved at call time so tests and services
// can redirect the CodexPro state home via CODEXPRO_HOME (src/config.ts:580).
// The operator-controlled root is fail-closed asserted to resolve to a fully
// qualified native path before any child state path is joined beneath it.
function expandHomeValue(value: string): string {
  if (value === "~") return os.homedir();
  if (value.startsWith("~/") || value.startsWith(`~${path.sep}`)) return path.join(os.homedir(), value.slice(2));
  return value;
}

export function approvalsStateDir(): string {
  const configured = process.env.CODEXPRO_HOME;
  const home = configured && configured.trim() ? expandHomeValue(configured) : path.join(os.homedir(), ".codexpro");
  const resolvedHome = path.resolve(home);
  if (!isFullyQualifiedNativePath(resolvedHome)) {
    throw approvalError("CODEXPRO_HOME must resolve to a fully qualified native path.");
  }
  return path.join(resolvedHome, "approvals");
}

function validateApprovalId(value: unknown): string {
  if (typeof value !== "string" || !APPROVAL_ID_PATTERN.test(value)) {
    throw approvalError("invalid or forged approval id.");
  }
  return value;
}

function directories() {
  const base = approvalsStateDir();
  return {
    base,
    pending: path.join(base, "pending"),
    resolved: path.join(base, "resolved"),
    locks: path.join(base, "locks")
  };
}

// Every approval-id-to-path join re-asserts the strict APPROVAL_ID_PATTERN so
// the state-record key can never traverse out of its bounded directory.
function pendingFilePath(approvalId: string): string {
  return path.join(directories().pending, `${validateApprovalId(approvalId)}.json`);
}

function resolvedFilePath(approvalId: string): string {
  return path.join(directories().resolved, `${validateApprovalId(approvalId)}.json`);
}

function lockFilePath(approvalId: string): string {
  return path.join(directories().locks, `${validateApprovalId(approvalId)}.lock`);
}

// withStateRecordLock creates only its lock's parent directory; the pending
// and resolved trees are created here so the state-record writes always have
// their bounded, operator-private destination.
async function ensureLayout(): Promise<void> {
  const { pending, resolved, locks } = directories();
  await fsp.mkdir(pending, { recursive: true, mode: 0o700 });
  await fsp.mkdir(resolved, { recursive: true, mode: 0o700 });
  await fsp.mkdir(locks, { recursive: true, mode: 0o700 });
}

function validateCreateInput(input: CreateHookCommandApprovalInput): {
  root: string;
  identity: string;
  toolName: CommandApprovalTool;
  cwd: string;
  argumentsSha256: string;
  command: string;
  commandSha256: string;
  dialect: CommandApprovalDialect;
  targets: CommandApprovalTarget[];
  affected: string[];
  policySha256: string | null;
  contextSha256: string | null;
  runtimeName: string;
  accessProfile: string;
  operationId?: string;
  connectionId?: string;
  ttlMs: number;
  category: string;
  reason: string;
  riskContext?: string;
  advisories?: string[];
} {
  if (!isFullyQualifiedNativePath(input.root)) throw approvalError("workspace root must be a fully qualified native directory path.");
  const root = path.resolve(input.root);
  if (!isHex64(input.identity)) throw approvalError("workspace root identity hash must be a sha256 hex digest.");
  if (input.toolName !== "bash" && input.toolName !== "start_workspace_process") {
    throw approvalError("toolName must be bash or start_workspace_process.");
  }
  if (!isFullyQualifiedNativePath(input.cwd)) throw approvalError("execution cwd must be a fully qualified native directory path.");
  const cwd = path.resolve(input.cwd);
  const argumentsSha256 = argumentsSha256Of(input.executionArguments);
  const contextSha256 = validateContextSha256(input.contextSha256);
  const runtimeName = validateExecutionLabel(input.runtimeName, "runtime name");
  const accessProfile = validateExecutionLabel(input.accessProfile, "access profile");
  if (typeof input.command !== "string" || !input.command.trim() || input.command.includes("\0")) {
    throw approvalError("an exact command string is required.");
  }
  if (input.command.length > MAX_BASH_COMMAND_UTF16) {
    throw approvalError(`command exceeds the ${MAX_BASH_COMMAND_UTF16} UTF-16 unit bash safety bound.`);
  }
  if (input.dialect !== "sh" && input.dialect !== "ps" && input.dialect !== "cmd") {
    throw approvalError("dialect must be sh, ps or cmd.");
  }
  const policy = input.policySha256 === null ? null : isHex64(input.policySha256) ? input.policySha256 : undefined;
  if (policy === undefined) throw approvalError("policy fingerprint must be null or a sha256 hex digest.");
  if (input.operationId !== undefined && (typeof input.operationId !== "string" || !OPERATION_ID_PATTERN.test(input.operationId))) {
    throw approvalError("operation id must be a short identifier.");
  }
  if (input.connectionId !== undefined && (typeof input.connectionId !== "string" || !CONNECTION_ID_PATTERN.test(input.connectionId))) {
    throw approvalError("connection id must be a UUID.");
  }
  const ttlMs = input.ttlMs === undefined ? DEFAULT_TTL_MS : input.ttlMs;
  if (!Number.isInteger(ttlMs) || ttlMs < MIN_TTL_MS || ttlMs > MAX_TTL_MS) {
    throw approvalError(`ttlMs must be an integer between ${MIN_TTL_MS} and ${MAX_TTL_MS} ms.`);
  }
  return {
    root,
    identity: input.identity,
    toolName: input.toolName,
    cwd,
    argumentsSha256,
    command: input.command,
    commandSha256: sha256Hex(input.command),
    dialect: input.dialect,
    targets: validateBoundTargets(input.targets),
    affected: validateAffected(input.affected),
    policySha256: policy,
    contextSha256,
    runtimeName,
    accessProfile,
    ...(input.operationId !== undefined ? { operationId: input.operationId } : {}),
    ...(input.connectionId !== undefined ? { connectionId: input.connectionId } : {}),
    ttlMs,
    category: boundedText(input.category, MAX_CATEGORY_LENGTH, "consequence category"),
    reason: boundedDisplayText(input.reason, MAX_REASON_LENGTH, "classification reason"),
    ...(input.riskContext !== undefined ? { riskContext: redactSensitiveText(boundedText(input.riskContext, MAX_RISK_CONTEXT_LENGTH, "risk context")) } : {}),
    ...(input.advisories !== undefined ? { advisories: validateAdvisoryCategories(input.advisories) } : {})
  };
}

// Advisory categories are short display labels (system_utility, git_maintenance,
// ...); deduplicated and bounded so the record and the confirmation page stay
// small regardless of how many advisories a compound classification produced.
function validateAdvisoryCategories(values: string[]): string[] {
  if (!Array.isArray(values)) throw approvalError("advisory categories must be an array.");
  const deduped: string[] = [];
  for (const value of values) {
    const category = boundedText(value, MAX_CATEGORY_LENGTH, "advisory category");
    if (!deduped.some(existing => existing === category)) deduped.push(category);
    if (deduped.length > MAX_ADVISORY_CATEGORIES) throw approvalError(`at most ${MAX_ADVISORY_CATEGORIES} advisory categories are allowed.`);
  }
  return deduped;
}

function isExpired(record: { expiresAt: string }): boolean {
  const expiresAtMs = Date.parse(record.expiresAt);
  return !Number.isFinite(expiresAtMs) || expiresAtMs <= Date.now();
}

function sanitizePendingRecord(raw: unknown, approvalId: string): HookCommandApprovalRecord {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw approvalError("malformed approval record.");
  const value = raw as Record<string, unknown>;
  if (value.schemaVersion !== 1 || value.kind !== "hook-command-approval") {
    throw approvalError("unsupported approval record schema.");
  }
  assertStateRecordKey(value, approvalId, typeof value.workspaceRootIdentity === "string" ? value.workspaceRootIdentity : "");
  const base = validateCreateInput({
    root: value.workspaceRoot as string,
    identity: value.workspaceRootIdentity as string,
    toolName: value.toolName as CommandApprovalTool,
    cwd: value.cwd as string,
    executionArguments: {},
    command: value.command as string,
    dialect: value.dialect as CommandApprovalDialect,
    targets: value.targets as CommandApprovalTarget[],
    affected: value.affected as string[],
    policySha256: value.policySha256 === null ? null : value.policySha256 as string,
    contextSha256: value.contextSha256 === null ? null : value.contextSha256 as string,
    runtimeName: value.runtimeName as string,
    accessProfile: value.accessProfile as string,
    ...(value.operationId !== undefined ? { operationId: value.operationId as string } : {}),
    ...(value.connectionId !== undefined ? { connectionId: value.connectionId as string } : {}),
    ...(value.riskContext !== undefined ? { riskContext: value.riskContext as string } : {}),
    ...(value.advisories !== undefined ? { advisories: value.advisories as string[] } : {}),
    category: value.category as string,
    reason: value.reason as string
  });
  if (typeof value.commandSha256 !== "string" || !sameHex(value.commandSha256, base.commandSha256)) {
    throw approvalError("approval record command digest does not match its stored command.");
  }
  // The record stores only the arguments digest, never the raw arguments, so
  // the stored digest is format-checked here and byte-compared at consumption.
  validateArgumentsSha256(value.argumentsSha256);
  if (value.operationId !== undefined && (typeof value.operationId !== "string" || !OPERATION_ID_PATTERN.test(value.operationId))) {
    throw approvalError("malformed approval operation id.");
  }
  if (value.connectionId !== undefined && (typeof value.connectionId !== "string" || !CONNECTION_ID_PATTERN.test(value.connectionId))) {
    throw approvalError("malformed approval connection id.");
  }
  for (const key of ["createdAt", "expiresAt"] as const) {
    if (typeof value[key] !== "string" || !Number.isFinite(Date.parse(value[key] as string))) {
      throw approvalError(`malformed approval ${key} timestamp.`);
    }
  }
  if (typeof value.confirmPath !== "string" || typeof value.confirmToken !== "string" ||
      !TOKEN_PATTERN.test(value.confirmToken) || value.confirmPath !== `/approvals/${approvalId}/confirm/${value.confirmToken}`) {
    throw approvalError("malformed approval confirmation binding.");
  }
  if (value.decision !== undefined && value.decision !== "approved") {
    throw approvalError("malformed approval decision marker.");
  }
  if ((value.decision === undefined) !== (value.decidedAt === undefined) ||
      (value.decidedAt !== undefined && (typeof value.decidedAt !== "string" || !Number.isFinite(Date.parse(value.decidedAt))))) {
    throw approvalError("malformed approval decision timestamp.");
  }
  const record: HookCommandApprovalRecord = {
    schemaVersion: 1,
    id: approvalId,
    workspaceId: base.identity,
    kind: "hook-command-approval",
    toolName: base.toolName,
    cwd: base.cwd,
    argumentsSha256: value.argumentsSha256 as string,
    command: base.command,
    commandSha256: base.commandSha256,
    dialect: base.dialect,
    targets: base.targets,
    affected: base.affected,
    workspaceRoot: base.root,
    workspaceRootIdentity: base.identity,
    policySha256: base.policySha256,
    contextSha256: base.contextSha256,
    runtimeName: base.runtimeName,
    accessProfile: base.accessProfile,
    ...(base.operationId !== undefined ? { operationId: base.operationId } : {}),
    ...(base.connectionId !== undefined ? { connectionId: base.connectionId } : {}),
    category: base.category,
    reason: base.reason,
    ...(base.riskContext !== undefined ? { riskContext: base.riskContext } : {}),
    ...(base.advisories !== undefined ? { advisories: base.advisories } : {}),
    createdAt: value.createdAt as string,
    expiresAt: value.expiresAt as string,
    confirmPath: value.confirmPath as string,
    confirmToken: value.confirmToken,
    ...(value.decision !== undefined ? { decision: "approved" as const } : {}),
    ...(value.decidedAt !== undefined ? { decidedAt: value.decidedAt as string } : {})
  };
  // The storage key must stay bound to the record identity (id + workspace).
  assertStateRecordKey(record, approvalId, record.workspaceRootIdentity);
  return record;
}

async function readPendingRecord(approvalId: string): Promise<HookCommandApprovalRecord> {
  let raw: unknown;
  try {
    raw = await readStateJson(pendingFilePath(approvalId), MAX_APPROVAL_RECORD_BYTES);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") throw await unknownApprovalError(approvalId);
    throw error;
  }
  return sanitizePendingRecord(raw, approvalId);
}

async function readResolvedRecord(approvalId: string): Promise<ResolvedApprovalRecord | null> {
  try {
    const raw = await readStateJson(resolvedFilePath(approvalId), MAX_APPROVAL_RECORD_BYTES);
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw approvalError("malformed resolved approval record.");
    const value = raw as Record<string, unknown>;
    if (value.schemaVersion !== 1 || value.id !== approvalId ||
        (value.outcome !== "approved" && value.outcome !== "denied" && value.outcome !== "expired")) {
      throw approvalError("malformed resolved approval record.");
    }
    return raw as ResolvedApprovalRecord;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
}

async function unknownApprovalError(approvalId: string): Promise<Error> {
  const resolved = await readResolvedRecord(approvalId).catch(() => null);
  if (resolved?.outcome === "denied") return approvalError(`approval ${approvalId} was denied locally.`);
  if (resolved) return approvalError(`approval ${approvalId} was already ${resolved.outcome}.`);
  return approvalError(`unknown approval id: ${approvalId}`);
}

// Move a pending record out of consumable state: the pending file is removed
// first (consumption becomes impossible even if the process dies here), then
// the outcome is appended to the resolved log. Both confirmation credential
// fields are stripped from the durable resolved copy.
async function resolveRecordLocked(
  record: HookCommandApprovalRecord,
  outcome: ApprovalOutcome,
  assertOwned: () => Promise<void>,
  voidReason?: string
): Promise<ResolvedApprovalRecord> {
  await assertOwned();
  await ensureLayout();
  await fsp.unlink(pendingFilePath(record.id));
  const { confirmToken: _strippedToken, confirmPath: _strippedPath, ...withoutCredentials } = record;
  const resolved: ResolvedApprovalRecord = {
    ...withoutCredentials,
    outcome,
    resolvedAt: new Date().toISOString(),
    ...(voidReason !== undefined ? { voidReason } : {})
  };
  await writeStateJsonAtomic(resolvedFilePath(record.id), resolved, MAX_APPROVAL_RECORD_BYTES, assertOwned);
  return resolved;
}

export async function createHookCommandApproval(input: CreateHookCommandApprovalInput): Promise<PendingHookCommandApproval> {
  const validated = validateCreateInput(input);
  // Creation is a privileged local act: verify the presented identity against
  // the live workspace root, like operation receipts do (src/operations/manager.ts).
  assertWorkspaceRootIdentity({ root: validated.root }, validated.identity);
  const approvalId = `appr_${randomUUID()}`;
  const confirmToken = randomBytes(16).toString("hex");
  const now = Date.now();
  const record: HookCommandApprovalRecord = {
    schemaVersion: 1,
    id: approvalId,
    workspaceId: validated.identity,
    kind: "hook-command-approval",
    toolName: validated.toolName,
    cwd: validated.cwd,
    argumentsSha256: validated.argumentsSha256,
    command: validated.command,
    commandSha256: validated.commandSha256,
    dialect: validated.dialect,
    targets: validated.targets,
    affected: validated.affected,
    workspaceRoot: validated.root,
    workspaceRootIdentity: validated.identity,
    policySha256: validated.policySha256,
    contextSha256: validated.contextSha256,
    runtimeName: validated.runtimeName,
    accessProfile: validated.accessProfile,
    ...(validated.operationId !== undefined ? { operationId: validated.operationId } : {}),
    ...(validated.connectionId !== undefined ? { connectionId: validated.connectionId } : {}),
    category: validated.category,
    reason: validated.reason,
    ...(validated.riskContext !== undefined ? { riskContext: validated.riskContext } : {}),
    ...(validated.advisories !== undefined ? { advisories: validated.advisories } : {}),
    createdAt: new Date(now).toISOString(),
    expiresAt: new Date(now + validated.ttlMs).toISOString(),
    confirmPath: `/approvals/${approvalId}/confirm/${confirmToken}`,
    confirmToken
  };
  await ensureLayout();
  await withStateRecordLock(lockFilePath(approvalId), async assertOwned => {
    await assertOwned();
    await writeStateJsonAtomic(pendingFilePath(approvalId), record, MAX_APPROVAL_RECORD_BYTES, assertOwned);
  });
  return { approvalId, expiresAt: record.expiresAt, confirmPath: record.confirmPath };
}

// Full binding comparison, shared by the pre-check and the locked consumption
// path: exact command text, workspace root + live identity, policy fingerprint,
// bound tool type, canonical cwd, normalized execution arguments and the bound
// target identity set must all match the approved record.
function assertBindingMatchesRecord(record: HookCommandApprovalRecord, binding: AssertApprovalBinding): void {
  if (!isHex64(binding.identity)) throw approvalError("presented workspace root identity must be a sha256 hex digest.");
  if (!sameHex(binding.identity, record.workspaceRootIdentity)) {
    throw approvalError("workspace root identity does not match the approved record.");
  }
  if (!isFullyQualifiedNativePath(binding.root) || !sameRoot(binding.root, record.workspaceRoot)) {
    throw approvalError("workspace root does not match the approved record.");
  }
  if (typeof binding.command !== "string" || !sameHex(sha256Hex(binding.command), record.commandSha256)) {
    throw approvalError("command does not match the approved record (exact command text required).");
  }
  if (binding.policySha256 === null) {
    if (record.policySha256 !== null) throw approvalError("the approval was bound to a workspace policy fingerprint, but none was presented.");
  } else if (!isHex64(binding.policySha256) || record.policySha256 === null || !sameHex(binding.policySha256, record.policySha256)) {
    throw approvalError("policy fingerprint does not match the approved record.");
  }
  if (binding.toolName !== record.toolName) {
    throw approvalError(`tool type does not match the approved record (approved for ${record.toolName}).`);
  }
  if (!isFullyQualifiedNativePath(binding.cwd) || !sameRoot(binding.cwd, record.cwd)) {
    throw approvalError("execution working directory does not match the approved record.");
  }
  if (!sameHex(argumentsSha256Of(binding.executionArguments), record.argumentsSha256)) {
    throw approvalError("execution arguments do not match the approved record (exact normalized arguments required).");
  }
  const presentedTargets = validateBoundTargets(binding.targets);
  if (presentedTargets.length !== record.targets.length ||
      presentedTargets.some((target, index) => !sameTargetPath(record.targets[index], target))) {
    throw approvalError("bound target identities do not match the approved record.");
  }
  const presentedContext = validateContextSha256(binding.contextSha256);
  if (record.contextSha256 === null) {
    if (presentedContext !== null) throw approvalError("the approval was bound without an execution-context digest, but one was presented.");
  } else if (presentedContext === null || !sameHex(presentedContext, record.contextSha256)) {
    throw approvalError("execution context does not match the approved record (the repository or command state changed).");
  }
  if (record.runtimeName !== validateExecutionLabel(binding.runtimeName, "runtime name") ||
      record.accessProfile !== validateExecutionLabel(binding.accessProfile, "access profile")) {
    throw approvalError("runtime or access profile does not match the approved record (approval authority is stale).");
  }
  if (record.operationId !== undefined || binding.operationId !== undefined) {
    if (record.operationId === undefined || binding.operationId === undefined || binding.operationId !== record.operationId) {
      throw approvalError("operation identity does not match the approved record.");
    }
  }
  if (record.connectionId !== undefined || binding.connectionId !== undefined) {
    if (record.connectionId === undefined || binding.connectionId === undefined || binding.connectionId !== record.connectionId) {
      throw approvalError("requesting connection does not match the approved record.");
    }
  }
}

// Live target re-verification: every bound target must still be in the exact
// state pinned at approval time. Content changes (full hash within the 256 MiB
// bound), directory-object identity changes (replaced or recreated
// directories), kind changes and absent-now-present all fail closed.
async function assertTargetsUnchanged(record: HookCommandApprovalRecord): Promise<void> {
  for (const target of record.targets) {
    if (target.kind === "absent") {
      const stat = await fsp.lstat(target.path).catch((error: NodeJS.ErrnoException) => {
        if (error.code === "ENOENT") return null;
        throw error;
      });
      if (stat !== null) throw approvalError(`bound target ${target.path} was created after approval; the approval is void.`);
      continue;
    }
    const stat = await fsp.lstat(target.path).catch((error: NodeJS.ErrnoException) => {
      if (error.code === "ENOENT") return null;
      throw error;
    });
    if (stat === null) throw approvalError(`bound target ${target.path} was removed after approval; the approval is void.`);
    const kind = stat.isDirectory() ? "directory" : stat.isFile() ? "file" : "other";
    if (kind !== target.kind) {
      throw approvalError(`bound target ${target.path} changed type after approval; the approval is void.`);
    }
    if (target.kind === "directory") {
      let observedIdentity: string;
      try {
        observedIdentity = captureDirectoryIdentity(target.path);
      } catch {
        throw approvalError(`bound target ${target.path} is no longer a stable directory; the approval is void.`);
      }
      if (target.identity === null || !sameHex(observedIdentity, target.identity)) {
        throw approvalError(`bound directory ${target.path} was replaced after approval; the approval is void.`);
      }
      if (target.children !== null && target.children !== undefined) {
        // APR-03: directory-object identity does not bind descendants, so a
        // consequential directory target also re-verifies its depth-1
        // material snapshot (membership, kind and file sizes).
        const recorded = [...target.children].sort((a, b) => a.name.localeCompare(b.name));
        const names = await fsp.readdir(target.path).catch(() => null);
        if (names === null) throw approvalError(`bound directory ${target.path} is no longer readable; the approval is void.`);
        const observed: CommandApprovalTargetChild[] = [];
        let unreadableChildren = 0;
        for (const name of names.slice(0, 65)) {
          const childStat = await fsp.lstat(path.join(target.path, name)).catch(() => null);
          // A child whose own lstat fails (ACL, concurrent removal, AV handle)
          // can never be proven unchanged: void instead of silently skipping
          // it out of the compared set.
          if (childStat === null) { unreadableChildren += 1; continue; }
          observed.push({ name, directory: childStat.isDirectory(), sizeBytes: childStat.isDirectory() ? null : Number(childStat.size) });
        }
        if (unreadableChildren > 0 && recorded.length <= 64) {
          throw approvalError(`bound directory ${target.path} contains unprovable entries after approval; the approval is void.`);
        }
        const seen = [...observed].sort((a, b) => a.name.localeCompare(b.name));
        if (seen.length > 64 && recorded.length <= 64) throw approvalError(`bound directory ${target.path} grew beyond its approved snapshot; the approval is void.`);
        const sameSet = seen.length === recorded.length && seen.every((child, index) =>
          child.name === recorded[index].name && child.directory === recorded[index].directory &&
          (child.directory || child.sizeBytes === recorded[index].sizeBytes));
        if (!sameSet) throw approvalError(`bound directory ${target.path}'s contents changed after approval; the approval is void.`);
      }
      continue;
    }
    if (target.kind === "file") {
      // APR-01/02: the pinned native file object must still be the same
      // object (an identical-content replacement is a different object and
      // voids the approval) AND its full content must still match, re-captured
      // through one stable handle with pre/post verification.
      const pin = await captureTargetFilePin(target.path);
      if (target.identity !== null && !sameHex(pin.identity, target.identity)) {
        throw approvalError(`bound target ${target.path} was replaced after approval; the approval is void.`);
      }
      if (target.sha256 !== null && !sameHex(pin.sha256, target.sha256)) {
        throw approvalError(`bound target ${target.path} was modified after approval; the approval is void.`);
      }
    }
  }
}

export async function assertApprovalConsumable(
  approvalId: string,
  binding: AssertApprovalBinding
): Promise<HookCommandApprovalRecord> {
  validateApprovalId(approvalId);
  const record = await readPendingRecord(approvalId);
  if (isExpired(record)) {
    throw approvalError(`approval ${approvalId} expired at ${record.expiresAt}.`);
  }
  assertBindingMatchesRecord(record, binding);
  // The bound workspace must still be the same directory object at use time.
  assertWorkspaceRootIdentity({ root: record.workspaceRoot }, record.workspaceRootIdentity);
  return record;
}

/**
 * One-time consumption inside the record lock. Independently requires the
 * operator's affirmative decision marker, revalidates the complete request
 * binding, and re-verifies every bound filesystem target against live state
 * within the same locked operation. A target changed since approval voids the
 * record (resolved as denied with a voidReason) and refuses execution.
 */
export async function consumeApproval(approvalId: string, binding: AssertApprovalBinding): Promise<ResolvedApprovalRecord> {
  validateApprovalId(approvalId);
  await ensureLayout();
  return withStateRecordLock(lockFilePath(approvalId), async assertOwned => {
    const record = await readPendingRecord(approvalId);
    if (isExpired(record)) {
      await resolveRecordLocked(record, "expired", assertOwned);
      throw approvalError(`approval ${approvalId} expired at ${record.expiresAt}.`);
    }
    // Fail closed on anything but the operator's own affirmative page decision.
    if (record.decision !== "approved") {
      throw approvalError(`approval ${approvalId} has not been affirmatively approved by the operator; consumption refused.`);
    }
    assertBindingMatchesRecord(record, binding);
    assertWorkspaceRootIdentity({ root: record.workspaceRoot }, record.workspaceRootIdentity);
    try {
      await assertTargetsUnchanged(record);
    } catch (error) {
      // The durable resolved log carries a stable short reason; the thrown
      // error carries the precise target and cause.
      await resolveRecordLocked(record, "denied", assertOwned, "target modified since approval");
      throw error;
    }
    // Re-verification may be expensive; an approval must still be current
    // immediately before consumption, not only when the lock was acquired.
    if (isExpired(record)) {
      await resolveRecordLocked(record, "expired", assertOwned);
      throw approvalError(`approval ${approvalId} expired at ${record.expiresAt}.`);
    }
    return resolveRecordLocked(record, "approved", assertOwned);
  });
}

export interface ApprovedUnconsumedLookup {
  command: string;
  root: string;
  identity: string;
  policySha256: string | null;
  toolName: CommandApprovalTool;
  cwd: string;
  executionArguments: CommandApprovalArguments;
  targets: CommandApprovalTarget[];
  contextSha256: string | null;
  runtimeName: string;
  accessProfile: string;
  operationId?: string;
  /** Requesting connection identity; approvals never serve another connection. */
  connectionId?: string;
}

function matchesApprovedBinding(record: HookCommandApprovalRecord, lookup: ApprovedUnconsumedLookup): boolean {
  if (record.decision !== "approved") return false;
  if (record.commandSha256 !== sha256Hex(lookup.command)) return false;
  if (!sameRoot(record.workspaceRoot, lookup.root)) return false;
  if (!sameHex(record.workspaceRootIdentity, lookup.identity)) return false;
  if (lookup.policySha256 === null) {
    if (record.policySha256 !== null) return false;
  } else if (record.policySha256 === null || !sameHex(record.policySha256, lookup.policySha256)) {
    return false;
  }
  // Target content is NOT re-hashed here; consumption re-verifies live state
  // inside the lock. The scan only matches on the recorded identity pins.
  if (record.toolName !== lookup.toolName) return false;
  if (!isFullyQualifiedNativePath(lookup.cwd) || !sameRoot(record.cwd, lookup.cwd)) return false;
  if (!sameHex(record.argumentsSha256, argumentsSha256Of(lookup.executionArguments))) return false;
  const lookupTargets = (() => {
    try { return validateBoundTargets(lookup.targets); } catch { return null; }
  })();
  if (lookupTargets === null || lookupTargets.length !== record.targets.length ||
      lookupTargets.some((target, index) => !sameTargetPath(record.targets[index], target))) {
    return false;
  }
  // The context digest is deliberately NOT compared here: a moved repository
  // HEAD must still FIND the approved record so consumption can void it with
  // the truthful stale-state outcome, exactly like deferred target content
  // re-verification. Consumption re-compares it inside the lock.
  // Runtime and profile are compared here too: an approval granted under one
  // authority must never be found for a retry under changed authority.
  if (record.runtimeName !== lookup.runtimeName || record.accessProfile !== lookup.accessProfile) return false;
  if (record.operationId !== undefined || lookup.operationId !== undefined) {
    if (record.operationId === undefined || lookup.operationId === undefined || lookup.operationId !== record.operationId) return false;
  }
  if (record.connectionId !== undefined || lookup.connectionId !== undefined) {
    if (record.connectionId === undefined || lookup.connectionId === undefined || lookup.connectionId !== record.connectionId) return false;
  }
  return true;
}

/**
 * Resolves a pending approval as denied with a recorded void reason, inside
 * the record lock. Used when live state (e.g. the pinned Git HEAD) no longer
 * matches the approved binding: the stale approval is invalidated rather than
 * left pending or silently consumed.
 */
export async function voidApproval(approvalId: string, reason: string): Promise<ResolvedApprovalRecord> {
  validateApprovalId(approvalId);
  const voidReason = boundedText(reason, MAX_REASON_LENGTH, "void reason");
  await ensureLayout();
  return withStateRecordLock(lockFilePath(approvalId), async assertOwned => {
    const record = await readPendingRecord(approvalId);
    if (isExpired(record)) {
      await resolveRecordLocked(record, "expired", assertOwned);
      throw approvalError(`approval ${approvalId} expired at ${record.expiresAt}.`);
    }
    return resolveRecordLocked(record, "denied", assertOwned, voidReason);
  });
}

/**
 * Finds an operator-approved, not-yet-consumed approval bound to exactly this
 * command, workspace and policy fingerprint. The caller consumes the returned
 * id immediately before executing; consumption is one-time, so replay is
 * impossible. Never accepts records bound to different commands or workspaces.
 */
export async function findApprovedUnconsumedByBinding(lookup: ApprovedUnconsumedLookup): Promise<string | null> {
  await ensureLayout();
  const pendingDir = directories().pending;
  let names: string[];
  try {
    names = await fsp.readdir(pendingDir);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
  for (const fileName of names) {
    // readdir names carry the .json suffix; the approval id is the bare stem.
    const approvalId = fileName.endsWith(".json") ? fileName.slice(0, -".json".length) : fileName;
    if (!APPROVAL_ID_PATTERN.test(approvalId)) continue;
    try {
      const record = sanitizePendingRecord(await readStateJson(pendingFilePath(approvalId), MAX_APPROVAL_RECORD_BYTES), approvalId);
      if (matchesApprovedBinding(record, lookup)) return approvalId;
    } catch { /* unreadable or malformed records are skipped, never matched */ }
  }
  return null;
}

export async function denyApproval(approvalId: string): Promise<ResolvedApprovalRecord> {
  validateApprovalId(approvalId);
  await ensureLayout();
  return withStateRecordLock(lockFilePath(approvalId), async assertOwned => {
    const record = await readPendingRecord(approvalId);
    if (isExpired(record)) {
      await resolveRecordLocked(record, "expired", assertOwned);
      throw approvalError(`approval ${approvalId} expired at ${record.expiresAt}.`);
    }
    return resolveRecordLocked(record, "denied", assertOwned);
  });
}

// ---------------------------------------------------------------------------
// Client-facing status and cancellation (the approval_status / approval_cancel
// MCP tools). Both are connection-scoped: a client sees and withdraws only the
// requests its own connection created, and cancellation can never grant
// authority — it only resolves an unanswered request. The operator's
// interactive launcher remains the only approval surface.
// ---------------------------------------------------------------------------

export interface PendingApprovalSummary {
  approval_id: string;
  category: string;
  reason: string;
  command: string;
  created_at: string;
  expires_at: string;
  tool: string;
  /** True once the operator approved on the launcher; the next matching retry consumes it. */
  already_approved_by_operator: boolean;
}

// A type alias (not an interface) so the view assigns directly to the MCP
// structured-content record shape without losing its named fields.
export type ApprovalStatusView = {
  approval_id: string;
  state: "pending" | "approved_pending_consumption" | "approved" | "denied" | "expired" | "unknown";
  connection_scope: "own" | "other" | "unbound";
  /** Detail fields are present only on connection-scoped ("own") views. */
  category?: string;
  reason?: string;
  command?: string;
  created_at?: string;
  expires_at?: string;
  resolved_at?: string;
  /** Pending records past expiresAt stay pending until swept; consumption refuses them. */
  expired?: boolean;
}

function connectionScopeOf(record: { connectionId?: string }, connectionId: string | undefined): "own" | "other" | "unbound" {
  if (typeof record.connectionId !== "string") return "unbound";
  if (connectionId === undefined) return "other";
  return record.connectionId === connectionId ? "own" : "other";
}

function ownStatusFields(
  record: { category: string; reason: string; command: string; createdAt: string; expiresAt: string },
  view: ApprovalStatusView
): void {
  view.category = record.category;
  view.reason = boundedDisplayText(record.reason, MAX_STATUS_REASON_CHARS, "approval reason");
  view.command = boundedDisplayText(record.command, MAX_STATUS_COMMAND_CHARS, "approval command");
  view.created_at = record.createdAt;
  view.expires_at = record.expiresAt;
}

function statusViewFromRecord(record: HookCommandApprovalRecord, connectionId: string | undefined): ApprovalStatusView {
  const view: ApprovalStatusView = {
    approval_id: record.id,
    state: record.decision === "approved" ? "approved_pending_consumption" : "pending",
    connection_scope: connectionScopeOf(record, connectionId)
  };
  if (view.connection_scope === "own") {
    ownStatusFields(record, view);
    view.expired = isExpired(record);
  }
  return view;
}

async function resolvedStatusView(approvalId: string, connectionId: string | undefined): Promise<ApprovalStatusView | null> {
  let record: ResolvedApprovalRecord | null = null;
  try {
    record = await readResolvedRecord(approvalId);
  } catch {
    return null; // malformed resolved records report as unknown at the caller
  }
  if (record === null) return null;
  const view: ApprovalStatusView = {
    approval_id: record.id,
    state: record.outcome,
    connection_scope: connectionScopeOf(record, connectionId)
  };
  if (view.connection_scope === "own") {
    // Resolved records validate only their envelope, so a tampered or
    // corrupted record degrades to a bare state view instead of erroring the
    // whole status call.
    try {
      ownStatusFields(record, view);
      view.resolved_at = record.resolvedAt;
    } catch {
      /* detail fields stay absent */
    }
  }
  return view;
}

/** Bounded listing of pending approvals visible to one client connection. */
export async function listPendingApprovals(
  connectionId: string | undefined
): Promise<{ approvals: PendingApprovalSummary[]; other_pending_count: number; truncated: boolean }> {
  await ensureLayout();
  let names: string[];
  try {
    names = await fsp.readdir(directories().pending);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return { approvals: [], other_pending_count: 0, truncated: false };
    throw error;
  }
  const approvals: PendingApprovalSummary[] = [];
  let otherPendingCount = 0;
  let ownTotal = 0;
  for (const fileName of names) {
    if (!fileName.endsWith(".json")) continue;
    const approvalId = fileName.slice(0, -".json".length);
    if (!APPROVAL_ID_PATTERN.test(approvalId)) continue;
    let record: HookCommandApprovalRecord;
    try {
      record = sanitizePendingRecord(await readStateJson(pendingFilePath(approvalId), MAX_APPROVAL_RECORD_BYTES), approvalId);
    } catch {
      continue; // malformed records stay invisible to clients; consumption and the sweep fail closed
    }
    if (connectionScopeOf(record, connectionId) !== "own") {
      otherPendingCount += 1;
      continue;
    }
    ownTotal += 1;
    if (approvals.length < MAX_STATUS_LIST_ENTRIES) {
      approvals.push({
        approval_id: record.id,
        category: record.category,
        reason: boundedDisplayText(record.reason, MAX_STATUS_REASON_CHARS, "approval reason"),
        command: boundedDisplayText(record.command, MAX_STATUS_COMMAND_CHARS, "approval command"),
        created_at: record.createdAt,
        expires_at: record.expiresAt,
        tool: record.toolName,
        already_approved_by_operator: record.decision === "approved"
      });
    }
  }
  approvals.sort((left, right) => left.expires_at.localeCompare(right.expires_at) || left.approval_id.localeCompare(right.approval_id));
  return { approvals, other_pending_count: otherPendingCount, truncated: ownTotal > approvals.length };
}

/** Connection-scoped state of one approval request; details only for the owning connection. */
export async function approvalStatusForConnection(approvalId: string, connectionId: string | undefined): Promise<ApprovalStatusView> {
  validateApprovalId(approvalId);
  await ensureLayout();
  let pendingRecord: HookCommandApprovalRecord | null = null;
  try {
    pendingRecord = sanitizePendingRecord(await readStateJson(pendingFilePath(approvalId), MAX_APPROVAL_RECORD_BYTES), approvalId);
  } catch {
    pendingRecord = null; // absent or malformed — the resolved view decides what is reportable
  }
  if (pendingRecord !== null) return statusViewFromRecord(pendingRecord, connectionId);
  const resolved = await resolvedStatusView(approvalId, connectionId);
  if (resolved !== null) return resolved;
  return { approval_id: approvalId, state: "unknown", connection_scope: "own" };
}

/**
 * Withdraws one unanswered approval request on behalf of the connection that
 * created it. Never grants authority and never retracts an operator decision:
 * an operator-approved request refuses, an expired request resolves as
 * expired, and a foreign or unbound request refuses closed.
 */
export async function cancelPendingApproval(
  approvalId: string,
  connectionId: string | undefined,
  reason?: string
): Promise<{ outcome: "denied" | "expired"; resolved_at: string; void_reason?: string }> {
  validateApprovalId(approvalId);
  await ensureLayout();
  const voidReason = reason === undefined ? undefined : redactSensitiveText(boundedText(reason, MAX_REASON_LENGTH, "cancellation reason"));
  return withStateRecordLock(lockFilePath(approvalId), async assertOwned => {
    const record = await readPendingRecord(approvalId);
    if (connectionScopeOf(record, connectionId) !== "own") {
      throw approvalError("this approval request belongs to a different client connection or an unbound direct server; only the requesting connection or the operator launcher can withdraw it.");
    }
    if (isExpired(record)) {
      const resolved = await resolveRecordLocked(record, "expired", assertOwned);
      return { outcome: "expired", resolved_at: resolved.resolvedAt };
    }
    if (record.decision === "approved") {
      throw approvalError("the operator already approved this request; a client cannot retract that decision. The next matching execution attempt consumes it, or it expires naturally.");
    }
    const resolved = await resolveRecordLocked(record, "denied", assertOwned, voidReason ?? "withdrawn by the requesting client");
    return { outcome: "denied", resolved_at: resolved.resolvedAt, ...(voidReason !== undefined ? { void_reason: voidReason } : {}) };
  });
}

async function resolveIfExpiredLocked(approvalId: string, assertOwned: () => Promise<void>): Promise<boolean> {
  const record = await readPendingRecord(approvalId);
  if (!isExpired(record)) return false;
  await resolveRecordLocked(record, "expired", assertOwned);
  return true;
}

/** Bounded sweep: resolve at most MAX_SWEEP_ENTRIES expired pending records per call. */
export async function expireSweep(): Promise<ApprovalSweepResult> {
  const { pending } = directories();
  let names: string[];
  try {
    names = await fsp.readdir(pending);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return { scanned: 0, expired: 0 };
    throw error;
  }
  let scanned = 0;
  let expired = 0;
  for (const name of names.slice(0, MAX_SWEEP_ENTRIES)) {
    if (!name.endsWith(".json")) continue;
    const candidate = name.slice(0, -".json".length);
    if (!APPROVAL_ID_PATTERN.test(candidate)) continue;
    scanned += 1;
    try {
      const removed = await withStateRecordLock(lockFilePath(candidate), assertOwned => resolveIfExpiredLocked(candidate, assertOwned));
      if (removed) expired += 1;
    } catch {
      // Unreadable, malformed or contended records stay pending: consumption
      // of them fails closed through readPendingRecord, so the sweep never
      // deletes a record it cannot verify.
    }
  }
  return { scanned, expired };
}

// Expired pending records previously resolved only when a consumer touched
// them; production servers and launchers start this bounded sweep so the
// pending tree cannot accumulate stale authority unnoticed.
export function startApprovalExpirySweep(intervalMs = 300_000): () => void {
  const timer = setInterval(() => { void expireSweep().catch(() => { /* sweep retries on the next tick */ }); }, Math.max(60_000, intervalMs));
  timer.unref();
  return () => clearInterval(timer);
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, ch => (
    ch === "&" ? "&amp;" : ch === "<" ? "&lt;" : ch === ">" ? "&gt;" : ch === '"' ? "&quot;" : "&#39;"
  ));
}

function confirmationPage(record: HookCommandApprovalRecord): string {
  // The page shows the exact affected identities: the canonical binding target
  // paths observed at approval time plus the literal affected words from the
  // command — never a workspace-root stand-in.
  const boundTargets = record.targets.map(target => {
    const pins = target.kind === "file"
      ? target.sha256 !== null ? `sha256 ${target.sha256.slice(0, 12)}…` : `size ${target.sizeBytes ?? "?"} B`
      : target.kind;
    return `      <li><code>${escapeHtml(target.path)}</code> <span class="note">(${escapeHtml(pins)})</span></li>`;
  }).join("\n");
  const affected = record.affected.map(word => `      <li><code>${escapeHtml(word)}</code></li>`).join("\n");
  // Risk context (2026-12-23 tier decision): the double-check block travels
  // with the approval so the operator sees the risk, its reversibility and the
  // verification checklist on the page itself, above category and reason.
  const advisoryList = record.advisories?.length
    ? `\n    <ul>${record.advisories.map(category => `\n      <li>Advisory: ${escapeHtml(category)}</li>`).join("")}\n    </ul>`
    : "";
  const riskContextSection = record.riskContext === undefined && !record.advisories?.length ? "" :
    `  <dt>Risk context</dt><dd>${record.riskContext !== undefined ? `<pre>${escapeHtml(record.riskContext)}</pre>` : ""}${advisoryList}</dd>\n`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CodexPro Full · Command approval</title><style>body{font:14px/1.5 system-ui,sans-serif;margin:0;background:#f5f6f8;color:#172230}main{max-width:720px;margin:auto;padding:24px 16px}h1{font-size:20px}dl{display:grid;grid-template-columns:140px 1fr;gap:8px 12px}dt{font-weight:600}dd{margin:0;overflow-wrap:anywhere}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#fff;border:1px solid #d5dce5;border-radius:8px;padding:12px}ul{padding-left:18px;margin:0}form{display:flex;gap:8px;margin-top:18px}button{font:inherit;font-weight:600;min-height:40px;padding:8px 18px;border-radius:7px;border:1px solid #d5dce5;cursor:pointer}.deny{color:#c34f36;border-color:#c34f36}.note{color:#536477;font-size:12px}</style></head><body><main>
<h1>Command approval required</h1>
<p>An agent requested approval to run the following exact command in this workspace. Approve only if you accept the stated consequence. Approval records a decision; it does not run the command.</p>
<dl>
  <dt>Request ID</dt><dd><code>${escapeHtml(record.id)}</code></dd>
  <dt>Tool</dt><dd>${escapeHtml(record.toolName)}</dd>
  <dt>Command</dt><dd><pre>${escapeHtml(record.command)}</pre></dd>
  <dt>Working directory</dt><dd><code>${escapeHtml(record.cwd)}</code></dd>
  <dt>Workspace</dt><dd><code>${escapeHtml(record.workspaceRoot)}</code></dd>
  <dt>Targets</dt><dd><ul>
${boundTargets}
  </ul></dd>
  <dt>Affected</dt><dd><ul>
${affected}
  </ul></dd>
${riskContextSection}  <dt>Category</dt><dd>${escapeHtml(record.category)}</dd>
  <dt>Reason</dt><dd>${escapeHtml(record.reason)}</dd>
  <dt>Dialect</dt><dd>${escapeHtml(record.dialect)}</dd>
  <dt>Runtime</dt><dd>${escapeHtml(record.runtimeName)}</dd>
  <dt>Access profile</dt><dd>${escapeHtml(record.accessProfile)}</dd>
  <dt>Expires</dt><dd>${escapeHtml(record.expiresAt)}</dd>
</dl>
<p>Do not assume this operation is reversible. Closing the page without a decision does not approve the request.</p>
<form method="post" action="${escapeHtml(record.confirmPath)}">
  <button type="submit" name="decision" value="approve">Approve once</button>
  <button type="submit" name="decision" value="deny" class="deny">Deny</button>
</form>
<p class="note">This confirmation page is served only on this machine (127.0.0.1), expires with the approval, and accepts a single decision. The confirmation link is delivered on this machine only; it is never shown to the model. Execution requires a matching retry and re-verifies the bound targets. Approval is not evidence of execution or success.</p>
</main></body></html>`;
}

function decidedPage(decision: "approved" | "denied"): string {
  const next = decision === "approved" ? "Only an exact, still-valid retry can consume this approval." : "Do not retry this request without a new independent review.";
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>CodexPro Full · Decision ${decision}</title></head><body><main><h1>Decision recorded: ${decision}.</h1><p>No command has been started by this page. ${next} You can close this page.</p></main></body></html>`;
}

function sendJson(res: import("node:http").ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(value));
}

function sendPage(res: import("node:http").ServerResponse, status: number, html: string): void {
  res.writeHead(status, { "Content-Type": "text/html; charset=utf-8" });
  res.end(html);
}

function readBoundedBody(req: import("node:http").IncomingMessage, limit: number): Promise<string> {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > limit) {
        reject(approvalError("confirmation request body is too large."));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

/**
 * Local confirmation fallback for hosts without in-band input_required
 * support. The listener binds 127.0.0.1 on an ephemeral port only, is bound
 * to one approval via a random 128-bit token in the URL path, records a
 * single decision (the page's approve marker is written to the pending
 * record; a denial resolves the record), and auto-closes after the approval
 * expires plus a 60 s grace window. Consumption stays one-time through
 * consumeApproval regardless of how the approval was granted.
 */
export async function startApprovalConfirmationServer(approvalId: string): Promise<ApprovalConfirmationServerHandle> {
  validateApprovalId(approvalId);
  const record = await readPendingRecord(approvalId);
  if (isExpired(record)) {
    await withStateRecordLock(lockFilePath(approvalId), assertOwned => resolveIfExpiredLocked(approvalId, assertOwned));
    throw approvalError(`approval ${approvalId} expired at ${record.expiresAt}.`);
  }
  const http = await import("node:http");
  const expiresAtMs = Date.parse(record.expiresAt);
  let settleDecision: ((decision: ApprovalDecision) => void) | undefined;
  const decision = new Promise<ApprovalDecision>(resolve => { settleDecision = resolve; });
  let settled = false;
  const settle = (value: ApprovalDecision) => {
    if (settled) return;
    settled = true;
    settleDecision!(value);
  };
  let closed = false;
  let server: import("node:http").Server | undefined;
  let expiryTimer: NodeJS.Timeout | undefined;
  let port = 0;
  let base = "";

  const close = (): void => {
    if (closed) return;
    closed = true;
    if (expiryTimer) clearTimeout(expiryTimer);
    activeConfirmationIds.delete(approvalId);
    server?.close();
    server?.closeAllConnections();
  };

  const expectedAuthPath = record.confirmPath;
  const confirmTokenBuffer = Buffer.from(record.confirmToken, "utf8");

  server = http.createServer({
    requestTimeout: 10_000,
    headersTimeout: 5_000,
    maxHeaderSize: 8192
  }, async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
    const fail = (message: string, status = 400): never => { throw Object.assign(new Error(message), { status }); };
    try {
      // Local-only binding, mirroring the local project settings editor.
      if (req.socket.remoteAddress !== "127.0.0.1") fail("Local listener only.", 403);
      if (req.headers.host !== `127.0.0.1:${port}`) fail("Local listener only.", 403);
      const url = new URL(req.url ?? "/", base);
      if (url.pathname !== expectedAuthPath) fail("Not found.", 404);
      const supplied = /^\/approvals\/(appr_[0-9a-f-]{36})\/confirm\/([0-9a-f]{32})$/.exec(url.pathname);
      const suppliedToken = supplied && supplied[1] === approvalId ? Buffer.from(supplied[2], "utf8") : null;
      if (!suppliedToken || suppliedToken.length !== confirmTokenBuffer.length || !timingSafeEqual(suppliedToken, confirmTokenBuffer)) {
        fail("Not found.", 404);
      }
      if (req.method === "GET") {
        const current = await readPendingRecord(approvalId).catch(error =>
          fail(error instanceof Error ? error.message : "approval is no longer pending.", 410));
        if (isExpired(current)) {
          await withStateRecordLock(lockFilePath(approvalId), assertOwned => resolveIfExpiredLocked(approvalId, assertOwned));
          fail(`approval ${approvalId} expired at ${current.expiresAt}.`, 410);
        }
        sendPage(res, 200, confirmationPage(current));
        return;
      }
      if (req.method === "POST") {
        if (req.headers.origin !== base) fail("Untrusted browser origin.", 403);
        if (!/^application\/x-www-form-urlencoded(?:;|$)/i.test(req.headers["content-type"] ?? "")) fail("Invalid confirmation request.", 403);
        const body = await readBoundedBody(req, CONFIRMATION_BODY_LIMIT);
        const decisions = new URLSearchParams(body).getAll("decision");
        if (decisions.length !== 1) fail("Exactly one decision is required.", 400);
        const requested = decisions[0];
        if (requested !== "approve" && requested !== "deny") fail("decision must be approve or deny.", 400);
        const outcome = requested === "approve" ? "approved" as const : "denied" as const;
        await withStateRecordLock(lockFilePath(approvalId), async assertOwned => {
          const current = await readPendingRecord(approvalId);
          if (isExpired(current)) {
            await resolveRecordLocked(current, "expired", assertOwned);
            fail(`approval ${approvalId} expired at ${current.expiresAt}.`, 410);
          }
          if (current.decision) fail("This confirmation was already decided; the token is single use.", 409);
          if (outcome === "approved") {
            // Record the operator's affirmative decision on the pending
            // record; consumption remains a separate one-time act so the
            // awaiting wiring can bind execution to consumeApproval.
            const decided: HookCommandApprovalRecord = { ...current, decision: "approved", decidedAt: new Date().toISOString() };
            await assertOwned();
            await writeStateJsonAtomic(pendingFilePath(approvalId), decided, MAX_APPROVAL_RECORD_BYTES, assertOwned);
          } else {
            await resolveRecordLocked(current, "denied", assertOwned);
          }
        });
        // The decision is durable before the browser receives its response.
        // A disconnected client must not keep an already decided request live.
        settle(outcome);
        if (res.destroyed) { close(); return; }
        res.once("finish", close);
        res.once("close", close);
        sendPage(res, 200, decidedPage(outcome));
        return;
      }
      fail("Method not allowed.", 405);
    } catch (error) {
      const status = (error as { status?: number }).status ?? 400;
      sendJson(res, status, { error: error instanceof Error ? error.message : "Invalid confirmation request." });
    }
  });
  server.maxConnections = 4;
  if (activeConfirmationIds.has(approvalId)) throw approvalError("confirmation is already open for this approval.");
  if (activeConfirmationIds.size >= MAX_ACTIVE_APPROVAL_CONFIRMATIONS) {
    throw approvalError("too many active local confirmation requests; resolve or allow existing requests to expire.");
  }
  activeConfirmationIds.add(approvalId);
  try {
    await new Promise<void>((resolve, reject) => {
      server!.once("error", reject);
      server!.listen(0, "127.0.0.1", () => resolve());
    });
  } catch (error) {
    activeConfirmationIds.delete(approvalId);
    throw error;
  }
  port = (server!.address() as { port: number }).port;
  base = `http://127.0.0.1:${port}`;
  // Neither the loopback listener nor the expiry timer may hold the event
  // loop: MCP hosts expect a stdio server to exit when its transport closes,
  // and a lingering confirmation child kept hosts (Claude Desktop, ZCode)
  // holding a node process for up to TTL+60 s after every approval-classified
  // request. While the host stays alive the page and the expiry sweep keep
  // working; once the transport closes the loop empties and the process exits.
  server!.unref();
  expiryTimer = setTimeout(() => {
    void withStateRecordLock(lockFilePath(approvalId), assertOwned => resolveIfExpiredLocked(approvalId, assertOwned))
      .catch(() => {})
      .then(() => {
        settle("expired");
        close();
      });
  }, Math.max(0, expiresAtMs + CONFIRMATION_GRACE_MS - Date.now()));
  expiryTimer.unref();
  return {
    approvalId,
    url: `${base}${record.confirmPath}`,
    confirmPath: record.confirmPath,
    port,
    decision,
    close
  };
}
