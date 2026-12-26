import { randomUUID } from "node:crypto";
import fs from "node:fs";
import type { ChildProcess } from "node:child_process";
import path from "node:path";
import { hasExpandedNativeAccess, type CodexProConfig } from "./config.js";
import { CodexProError, restricted, type PathGuard, type Workspace } from "./guard.js";
import {
  assertBashCommandAllowed,
  assertBashSession,
  prepareBashInvocation,
  type BashInvocation,
  decodeBashOutput,
  makeRestrictedBashEnv,
  resolveBashRuntime
} from "./bashOps.js";
import { redactSensitiveText } from "./redact.js";
import type { SafetyAdvisory } from "./fullAccessSafety.js";
import { resolveExecutionBackend, type BackendProcessHandle, type ExecutionBackend } from "./execution/index.js";
import type { OperationManager } from "./operations/manager.js";
import type { OperationSummary } from "./operations/types.js";

export type WorkspaceProcessState = "running" | "stopping" | "exited" | "failed";
export type WorkspaceProcessTerminationReason = "exit" | "signal" | "stopped" | "shutdown" | "spawn_error";

export interface WorkspaceProcessRecord {
  id: string;
  workspaceId: string;
  state: WorkspaceProcessState;
  cwd: string;
  startedAt: string;
  endedAt?: string;
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  terminationReason?: WorkspaceProcessTerminationReason;
  operationId: string;
  observedOutputBytes: number;
  retainedOutputBytes: number;
  droppedOutputBytes: number;
  error?: string;
  cleanupError?: string;
  cleanupDurationMs?: number;
  settleDurationMs?: number;
  commandTransport?: BashInvocation["transport"];
  safetyAdvisories?: SafetyAdvisory[];
  interactive?: boolean;
  inputBytesWritten?: number;
  inputOutcomeUnverified?: boolean;
}export interface ProcessOutputPage {
  processId: string;
  cursor: number;
  nextCursor: number;
  hasMore: boolean;
  truncated: boolean;
  droppedBytes: number;
  stdout: string;
  stderr: string;
}

export interface StartWorkspaceProcessRequest {
  command: string;
  cwd?: string;
  sessionId?: string;
  /** Keep stdin open and accept bounded input through sendInput. */
  interactive?: boolean;
  /**
   * An operator approval (bound to this exact command, workspace and policy)
   * already consumed by the caller replaces the classification verdict gate;
   * the advisories still surface on the record.
   */
  approvedCommand?: { advisories: SafetyAdvisory[] };
}

interface OutputChunk {
  start: number;
  end: number;
  stream: "stdout" | "stderr";
  data: Buffer;
}

interface ProcessEntry {
  id: string;
  child: ChildProcess;
  backend: ExecutionBackend;
  backendHandle: BackendProcessHandle;
  record: WorkspaceProcessRecord;
  chunks: OutputChunk[];
  observedBytes: number;
  retainedBytes: number;
  retainedLimit: number;
  droppedBefore: number;
  requestedTermination?: WorkspaceProcessTerminationReason;
  stopRequestedAt?: number;
  cleanupDurationMs?: number;
  stopPromise?: Promise<WorkspaceProcessRecord>;
  inputPending?: boolean;
  closed: Promise<void>;
  resolveClosed: () => void;
}

interface WorkspaceProcessManagerOptions {
  config: CodexProConfig;
  guard: PathGuard;
  workspace: Workspace;
  operationManager: OperationManager;
  maxProcesses?: number;
}function relativeCwd(workspace: Workspace, cwd: string): string {
  return path.relative(workspace.root, cwd).split(path.sep).join("/") || ".";
}

function boundedError(error: unknown): string {
  return redactSensitiveText(error instanceof Error ? error.message : String(error))
    .replace(/[\r\n\0]+/g, " ")
    .slice(0, 480);
}

function publicRecord(entry: ProcessEntry): WorkspaceProcessRecord {
  return {
    ...entry.record,
    observedOutputBytes: entry.observedBytes,
    retainedOutputBytes: entry.retainedBytes,
    droppedOutputBytes: entry.droppedBefore
  };
}

export class WorkspaceProcessManager {
  private readonly entries = new Map<string, ProcessEntry>();
  private readonly maxProcesses: number;
  private closing = false;

  constructor(private readonly options: WorkspaceProcessManagerOptions) {
    this.maxProcesses = Math.max(1, Math.min(options.maxProcesses ?? options.config.maxWorkspaceProcesses, 64));
  }

  async start(request: StartWorkspaceProcessRequest, config = this.options.config, guard = this.options.guard): Promise<WorkspaceProcessRecord> {
    if (this.closing) throw new CodexProError("Workspace process manager is closing.");
    const command = String(request.command ?? "");
    if (!command.trim()) throw new CodexProError("command is required.");
    const interactive = request.interactive === true;
    assertBashSession(config, request.sessionId);
    // Resolve the working directory before classification so canonical target
    // analysis sees the invocation cwd on the verdict path.
    const cwdResolved = guard.resolve(this.options.workspace, request.cwd ?? ".");
    const cwdIdentity = fs.statSync(cwdResolved.absPath, { bigint: true });
    const cwdCanonical = fs.realpathSync(cwdResolved.absPath);
    if (!fs.statSync(cwdResolved.absPath).isDirectory()) throw new CodexProError(`Process cwd is not a directory: ${cwdResolved.relPath}`);
    // An operator approval consumed by the caller (bound to this exact command,
    // workspace and policy) replaces the verdict gate: advisories still surface.
    const safetyAdvisories = request.approvedCommand
      ? request.approvedCommand.advisories
      : assertBashCommandAllowed(config, command, { workspacePath: cwdResolved.absPath });
    const active = [...this.entries.values()].filter((entry) => entry.record.state === "running" || entry.record.state === "stopping").length;
    if (active >= Math.min(this.maxProcesses, config.maxWorkspaceProcesses)) throw new CodexProError(`Workspace process limit reached (${this.maxProcesses}).`);

    const backend = resolveExecutionBackend(config);
    if (interactive && backend.kind !== "host") throw new CodexProError("Interactive processes require the host execution backend.");
    let hostExecutable: string | undefined;
    let invocation: BashInvocation | undefined;
    if (backend.kind === "host") {
      const runtime = resolveBashRuntime(config);
      if (!runtime.available || !runtime.executable) throw new CodexProError(runtime.error || "Bash is unavailable.");
      hostExecutable = runtime.executable;
      invocation = prepareBashInvocation(runtime, command);
    }
    const receipt = await this.options.operationManager.start({ kind: "workspace_process" });
    const id = `proc_${randomUUID()}`;    let resolveClosed!: () => void;
    const closed = new Promise<void>((resolve) => { resolveClosed = resolve; });
    let backendHandle: BackendProcessHandle;
    try {
      const verified = guard.resolve(this.options.workspace, request.cwd ?? ".");
      const current = fs.statSync(verified.absPath, { bigint: true });
      if (!current.isDirectory() || current.ino === 0n || current.dev !== cwdIdentity.dev || current.ino !== cwdIdentity.ino || fs.realpathSync(verified.absPath) !== cwdCanonical) throw new CodexProError("Process cwd changed before launch.");
      if (this.closing || [...this.entries.values()].filter(entry => entry.record.state === "running" || entry.record.state === "stopping").length >= Math.min(this.maxProcesses, config.maxWorkspaceProcesses)) throw new CodexProError("Workspace process limit reached or manager closing.");
      backendHandle = backend.start({
        config,
        workspace: this.options.workspace,
        command,
        cwdAbs: cwdCanonical,
        cwdRel: relativeCwd(this.options.workspace, cwdResolved.absPath),
        ...(interactive ? { hostStdin: true } : {}),
        ...(backend.kind === "host" ? { hostExecutable, hostArgs: invocation!.args, hostInput: invocation!.input, hostEnv: makeRestrictedBashEnv(config) } : {})
      });
    } catch (error) {
      await this.options.operationManager.fail(receipt.id, error).catch(() => {});
      throw error;
    }
    const child = backendHandle.child;
    const entry: ProcessEntry = {
      id,
      child,
      backend,
      backendHandle,
      record: {
        id,
        workspaceId: this.options.workspace.id,
        state: "running",
        cwd: relativeCwd(this.options.workspace, cwdResolved.absPath),
        startedAt: new Date().toISOString(),
        exitCode: null,
        signal: null,
        operationId: receipt.id,
        observedOutputBytes: 0,
        retainedOutputBytes: 0,
        droppedOutputBytes: 0,
        ...(interactive ? { interactive: true, inputBytesWritten: 0 } : {}),
        ...(invocation ? { commandTransport: invocation.transport } : {}),
        ...(hasExpandedNativeAccess(config.accessProfile) && config.bashMode === "full" ? { safetyAdvisories } : {})
      },
      chunks: [],
      observedBytes: 0,
      retainedBytes: 0,
      retainedLimit: config.maxProcessOutputBytes,
      droppedBefore: 0,
      closed,
      resolveClosed
    };
    this.entries.set(id, entry);

    child.stdout?.on("data", (chunk) => this.appendOutput(entry, "stdout", Buffer.from(chunk)));
    child.stderr?.on("data", (chunk) => this.appendOutput(entry, "stderr", Buffer.from(chunk)));
    child.stdin?.on("error", () => { entry.record.inputOutcomeUnverified = true; });
    child.on("error", (error) => this.handleSpawnError(entry, error));
    child.on("exit", (exitCode, signal) => this.handleExit(entry, exitCode, signal));
    child.on("close", () => this.handleClose(entry));
    return publicRecord(entry);
  }
  status(id: string): WorkspaceProcessRecord {
    return publicRecord(this.requireEntry(id));
  }

  list(): WorkspaceProcessRecord[] {
    return [...this.entries.values()].map((entry) => publicRecord(entry));
  }

  readOutput(id: string, options: { cursor?: number; maxBytes?: number } = {}, config = this.options.config): ProcessOutputPage {
    const entry = this.requireEntry(id);
    const requestedCursor = options.cursor ?? entry.droppedBefore;
    if (!Number.isInteger(requestedCursor) || requestedCursor < 0) throw new CodexProError("Process output cursor must be a non-negative integer.");
    if (requestedCursor > entry.observedBytes) throw new CodexProError(`Process output cursor is beyond available output: ${requestedCursor}.`);
    const cursor = Math.max(requestedCursor, entry.droppedBefore);
    const maxBytes = Math.max(1, Math.min(options.maxBytes ?? config.maxProcessReadBytes, config.maxProcessReadBytes));
    const limit = Math.min(entry.observedBytes, cursor + maxBytes);
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    let nextCursor = cursor;

    for (const chunk of entry.chunks) {
      if (chunk.end <= cursor || chunk.start >= limit) continue;
      const from = Math.max(cursor, chunk.start) - chunk.start;
      const to = Math.min(limit, chunk.end) - chunk.start;
      const slice = chunk.data.subarray(from, to);
      if (chunk.stream === "stdout") stdout.push(slice);
      else stderr.push(slice);
      nextCursor = Math.max(nextCursor, chunk.start + to);
    }
    return {
      processId: id,
      cursor,
      nextCursor,
      hasMore: nextCursor < entry.observedBytes,
      truncated: requestedCursor < entry.droppedBefore,
      droppedBytes: entry.droppedBefore,
      stdout: redactSensitiveText(decodeBashOutput(Buffer.concat(stdout), process.platform, true)),
      stderr: redactSensitiveText(decodeBashOutput(Buffer.concat(stderr), process.platform, true))
    };
  }

  async stop(id: string): Promise<WorkspaceProcessRecord> {
    return this.terminate(id, "stopped");
  }

  // Deliver bounded input to one owned interactive process. The entry lookup is
  // the authority check: only process ids issued by this manager are addressable,
  // and input is refused for anything that is not currently running.
  async sendInput(id: string, data: string, config = this.options.config): Promise<{ processId: string; bytesWritten: number; inputBytesWritten: number }> {
    const entry = this.requireEntry(id);
    if (!entry.record.interactive) throw restricted(`Process ${id} was not started as interactive; input is refused.`, "invalid_request");
    if (entry.record.state !== "running") throw restricted(`Process ${id} is ${entry.record.state}; input is refused.`, "invalid_request");
    const stdin = entry.child.stdin;
    if (!stdin || !stdin.writable) throw restricted(`Process ${id} has no writable stdin.`, "invalid_request");
    const payload = Buffer.from(String(data ?? ""), "utf8");
    if (payload.length === 0) throw restricted("input must not be empty.", "invalid_request");
    const cap = Math.max(1, config.maxProcessReadBytes);
    if (payload.length > cap) throw restricted(`Input is too large (${payload.length} bytes). Limit: ${cap} bytes per write.`, "invalid_request");
    if (entry.inputPending) throw restricted("Another input write is pending; inspect process output before sending more input.", "invalid_request");
    if (entry.record.inputOutcomeUnverified) throw restricted("Prior input outcome is unverified; reconcile the process instead of retrying input.", "invalid_request");
    entry.inputPending = true;
    try {
      await new Promise<void>((resolve, reject) => {
        let settled = false;
        const finish = (error?: Error | null) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          stdin.off("error", onError);
          stdin.off("close", onClose);
          if (error) reject(error);
          else resolve();
        };
        const onError = (error: Error) => finish(error);
        const onClose = () => finish(new Error("Input pipe closed before write confirmation."));
        const timer = setTimeout(() => finish(new Error("Input write confirmation timed out.")), 5000);
        stdin.once("error", onError);
        stdin.once("close", onClose);
        try { stdin.write(payload, finish); }
        catch (error) { finish(error instanceof Error ? error : new Error("Input write failed.")); }
      });
      entry.record.inputBytesWritten = (entry.record.inputBytesWritten ?? 0) + payload.length;
    } catch (error) {
      entry.record.inputOutcomeUnverified = true;
      throw new CodexProError("Input outcome unverified; do not retry blindly. " + boundedError(error));
    } finally {
      entry.inputPending = false;
    }
    return { processId: id, bytesWritten: payload.length, inputBytesWritten: entry.record.inputBytesWritten };
  }

  async close(): Promise<void> {
    if (this.closing) return;
    this.closing = true;
    const active = [...this.entries.values()].filter((entry) => entry.record.state === "running" || entry.record.state === "stopping");
    await Promise.allSettled(active.map((entry) => this.terminate(entry.id, "shutdown")));
  }
  private requireEntry(id: string): ProcessEntry {
    if (!/^proc_[A-Za-z0-9-]{1,80}$/.test(String(id ?? ""))) throw new CodexProError(`Unknown process id: ${id}`);
    const entry = this.entries.get(id);
    if (!entry) throw new CodexProError(`Unknown process id: ${id}`);
    return entry;
  }

  private appendOutput(entry: ProcessEntry, stream: "stdout" | "stderr", data: Buffer): void {
    if (!data.byteLength) return;
    const start = entry.observedBytes;
    const end = start + data.byteLength;
    entry.observedBytes = end;
    entry.retainedBytes += data.byteLength;
    entry.chunks.push({ start, end, stream, data });
    const maxRetained = Math.max(1, entry.retainedLimit);
    while (entry.retainedBytes > maxRetained && entry.chunks.length) {
      const first = entry.chunks[0];
      const excess = entry.retainedBytes - maxRetained;
      if (first.data.byteLength <= excess) {
        entry.chunks.shift();
        entry.retainedBytes -= first.data.byteLength;
        entry.droppedBefore = first.end;
        continue;
      }
      first.data = first.data.subarray(excess);
      first.start += excess;
      entry.retainedBytes -= excess;
      entry.droppedBefore = first.start;
    }
  }

  private handleSpawnError(entry: ProcessEntry, error: unknown): void {
    entry.record.state = "failed";
    entry.record.endedAt = new Date().toISOString();
    entry.record.terminationReason = "spawn_error";
    entry.record.error = boundedError(error);
    entry.resolveClosed();
    void this.options.operationManager.fail(entry.record.operationId, error).catch(() => {});
  }

  // An exited process no longer streams, so its retained output collapses to one
  // live read window. The newest tail is kept (dropped bytes are reported through
  // droppedBefore) and the exit record stays intact for status and receipts.
  private trimExitedOutput(entry: ProcessEntry): void {
    const cap = Math.max(1, this.options.config.maxProcessReadBytes);
    let excess = entry.retainedBytes - cap;
    while (excess > 0 && entry.chunks.length) {
      const first = entry.chunks[0];
      if (first.data.byteLength <= excess) {
        entry.chunks.shift();
        entry.retainedBytes -= first.data.byteLength;
        entry.droppedBefore = first.end;
        excess -= first.data.byteLength;
      } else {
        first.data = first.data.subarray(excess);
        first.start += excess;
        entry.retainedBytes -= excess;
        entry.droppedBefore = first.start;
        excess = 0;
      }
    }
  }

  // The OS exit event settles the record. The later close event only drains
  // the retained output: on Windows a surviving msys fork-layer descendant
  // can hold the inherited stdio handles long after the process itself died,
  // and keying the record's lifetime to the close event made a successful
  // stop report a full-command duration with unverified-exit errors.
  private handleExit(entry: ProcessEntry, exitCode: number | null, signal: NodeJS.Signals | null): void {
    if (entry.record.state === "failed" || entry.record.state === "exited") return;
    entry.record.state = "exited";
    entry.record.endedAt = new Date().toISOString();
    entry.record.exitCode = exitCode;
    entry.record.signal = signal;
    entry.record.terminationReason = (!entry.backendHandle.cleanupError && !entry.record.error ? entry.requestedTermination : undefined) ?? (signal ? "signal" : "exit");
    if (entry.backendHandle.cleanupError) entry.record.cleanupError = entry.backendHandle.cleanupError;
    // A stop-requested exit carries measured teardown timing: the accumulated
    // signal/sweep work and the request-to-exit settle span. A self-exit with
    // no stop request reports no timing — there was none to measure.
    if (entry.stopRequestedAt !== undefined && entry.cleanupDurationMs !== undefined) {
      entry.record.cleanupDurationMs = entry.cleanupDurationMs;
      entry.record.settleDurationMs = Math.max(0, Date.parse(entry.record.endedAt) - entry.stopRequestedAt);
    }
    entry.resolveClosed();
    const durationMs = Math.max(0, Date.now() - Date.parse(entry.record.startedAt));
    const summary: OperationSummary = { durationMs, exitCode, signal, terminationReason: entry.record.terminationReason, exitObserved: true, cleanupUnverified: Boolean(entry.record.cleanupError || entry.record.error) };
    if (entry.record.settleDurationMs !== undefined) {
      summary.cleanupDurationMs = entry.record.cleanupDurationMs;
      summary.settleDurationMs = entry.record.settleDurationMs;
    }
    void this.options.operationManager.complete(entry.record.operationId, summary).catch(() => { entry.record.error = "Exit observed; durable operation receipt update unverified."; });
  }
  private handleClose(entry: ProcessEntry): void {
    if (entry.record.state === "failed" || entry.record.state === "exited") this.trimExitedOutput(entry);
  }
  private async terminate(id: string, reason: "stopped" | "shutdown"): Promise<WorkspaceProcessRecord> {
    const entry = this.requireEntry(id);
    if (entry.record.state !== "running" && entry.record.state !== "stopping") return publicRecord(entry);
    if (entry.stopPromise) return entry.stopPromise;
    entry.record.state = "stopping";
    entry.requestedTermination = reason;
    entry.stopRequestedAt = Date.now();
    entry.stopPromise = this.attemptTermination(entry);
    return entry.stopPromise;
  }

  private async attemptTermination(entry: ProcessEntry): Promise<WorkspaceProcessRecord> {
    this.teardownAttempt(entry, "SIGTERM");
    if (entry.backendHandle.cleanupError && (entry.record.state === "running" || entry.record.state === "stopping")) entry.record.cleanupError = entry.backendHandle.cleanupError;
    const timeout = new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, 1_500);
      timer.unref();
    });
    await Promise.race([entry.closed, timeout]);
    if (["running", "stopping"].includes(entry.record.state)) {
      this.teardownAttempt(entry, "SIGKILL");
      if (entry.backendHandle.cleanupError && (entry.record.state === "running" || entry.record.state === "stopping")) entry.record.cleanupError = entry.backendHandle.cleanupError;
      await Promise.race([entry.closed, new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, 1_000);
        timer.unref();
      })]);
    }
    if (entry.record.state === "stopping") {
      // Retain active ownership and the started receipt until an actual close.
      // Repeated stop calls must not initiate another blind signal sequence.
      // The teardown work itself was still performed and measured; only the
      // settle span stays unknown because no exit was observed.
      if (entry.cleanupDurationMs !== undefined) entry.record.cleanupDurationMs = entry.cleanupDurationMs;
      entry.record.error = "Process exit unverified after bounded termination attempts; reconcile before retrying.";
    }
    return publicRecord(entry);
  }

  // Each signal attempt is measured wall time: the identity checks, the signal
  // and (on Windows) the bounded msys descendant sweep all run synchronously
  // inside backend.stop. A stop that THROWS mid-attempt must not skip
  // escalation or let the eventual exit be attributed to a clean stop: the
  // failure is recorded as cleanup evidence (with the partial duration spent
  // before the throw), the entry stays stopping, and the caller still sees the
  // raw rejection through the stop attempt surface.
  private teardownAttempt(entry: ProcessEntry, signal: NodeJS.Signals): void {
    const attemptStartedAt = Date.now();
    try {
      entry.backend.stop(entry.backendHandle, signal);
    } catch (error) {
      entry.cleanupDurationMs = (entry.cleanupDurationMs ?? 0) + Math.max(0, Date.now() - attemptStartedAt);
      const reasonText = error instanceof Error ? error.message : String(error);
      entry.record.cleanupError = `stop attempt (${signal}) failed before completing: ${reasonText}`;
      entry.backendHandle.cleanupError = entry.record.cleanupError;
      if (entry.record.state === "running" || entry.record.state === "stopping") entry.record.state = "stopping";
      throw error;
    }
    entry.cleanupDurationMs = (entry.cleanupDurationMs ?? 0) + Math.max(0, Date.now() - attemptStartedAt);
  }
}
