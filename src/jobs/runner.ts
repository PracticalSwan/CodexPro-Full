import fs from "node:fs";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import path from "node:path";
import { randomBytes } from "node:crypto";
import type { CodexProConfig } from "../config.js";
import { assertWorkspaceRootIdentity, type Workspace } from "../guard.js";
import { boundedJobText, hashWorkerNonce, type JobKind, type JobRecord, type JobWorkerIdentity, type JobTerminalResult } from "./types.js";
import type { JobStore } from "./store.js";
import { taskPolicyFingerprint } from "../taskStateOps.js";
// The shared process-start identity utility (with the per-process self
// capture) is the single implementation; runner.ts re-exports it for
// existing importers so the launcher's own identity can never be
// misrepresented by a transient probe failure under load.
import { processStartIdentity } from "../processIdentity.js";
export { processStartIdentity };

export interface StructuredJobProducerRegistration {
  kind: JobKind;
  workerEntrypoint: string;
  resumable: boolean;
}

export interface JobRunnerDeps {
  processStartIdentity?: (pid: number) => string | null;
  processAlive?: (pid: number) => boolean;
  signalProcess?: (pid: number) => boolean;
  spawnWorker?: (entrypoint: string, args: string[], env: NodeJS.ProcessEnv) => ChildProcess;
}

const producers = new Map<JobKind, StructuredJobProducerRegistration>();
export const STRUCTURED_JOB_ATTESTATION_GRACE_MS = 30_000;

export function registerStructuredJobProducer(input: StructuredJobProducerRegistration): () => void {
  if (input.kind !== "verification") throw new Error(`Unsupported structured job kind: ${String(input.kind)}`);
  const workerEntrypoint = path.resolve(input.workerEntrypoint);
  if (!fs.existsSync(workerEntrypoint) || !fs.statSync(workerEntrypoint).isFile()) throw new Error(`Structured job worker entrypoint is unavailable: ${workerEntrypoint}`);
  const current = producers.get(input.kind);
  if (current && current.workerEntrypoint !== workerEntrypoint) throw new Error(`Structured job producer already registered for ${input.kind}.`);
  producers.set(input.kind, { kind: input.kind, workerEntrypoint, resumable: Boolean(input.resumable) });
  return () => { if (producers.get(input.kind)?.workerEntrypoint === workerEntrypoint) producers.delete(input.kind); };
}export function registeredStructuredJobKinds(): JobKind[] { return [...producers.keys()]; }

function jobProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; }
  catch (error) { return (error as NodeJS.ErrnoException).code === "EPERM"; }
}

export function signalJobProcessTree(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  if (process.platform === "win32") {
    const result = spawnSync("taskkill", ["/pid", String(pid), "/t", "/f"], { stdio: "ignore", timeout: 5_000, windowsHide: true });
    return result.status === 0;
  }
  try { process.kill(-pid, "SIGTERM"); return true; }
  catch {
    try { process.kill(pid, "SIGTERM"); return true; } catch { return false; }
  }
}function workerEnv(nonce: string): NodeJS.ProcessEnv {
  const names = ["PATH", "Path", "SystemRoot", "WINDIR", "ComSpec", "PATHEXT", "TEMP", "TMP", "HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData", "CommonProgramFiles", "CommonProgramFiles(x86)", "CommonProgramW6432"];
  const normalize = (name: string) => process.platform === "win32" ? name.toUpperCase() : name;
  const allow = new Set(names.map(normalize));
  const env: NodeJS.ProcessEnv = { NO_COLOR: "1", CODEXPRO_JOB_WORKER_NONCE: nonce };
  for (const [key, value] of Object.entries(process.env)) if (value !== undefined && allow.has(normalize(key))) env[key] = value;
  return env;
}

function defaultSpawnWorker(entrypoint: string, args: string[], env: NodeJS.ProcessEnv): ChildProcess {
  return spawn(process.execPath, [entrypoint, ...args], { detached: true, stdio: "ignore", windowsHide: true, env });
}

export async function waitForProcessStartIdentity(
  pid: number,
  lookup: (pid: number) => string | null = processStartIdentity
): Promise<string | null> {
  for (let attempt = 0; attempt < 8; attempt += 1) {
    const identity = lookup(pid);
    if (identity) return identity;
    await new Promise((resolve) => setTimeout(resolve, 40));
  }
  return null;
}

export function assertStructuredJobBackend(config: CodexProConfig): void {
  if (config.executionBackend !== "host") throw new Error("Detached verification jobs are host-only; Docker execution is not supported for this worker lifecycle. Use supported synchronous checks or an explicitly selected local host profile.");
}

function runtimeForJob(config: CodexProConfig, record: JobRecord): CodexProConfig {
  return {
    ...config,
    defaultRoot: record.workspaceRoot,
    allowedRoots: [record.workspaceRoot],
    authToken: undefined,
    requireHttpToken: false,
    bashSessionId: undefined,
    requireBashSession: false,
    writeMode: "off",
    toolMode: "full",
    connectionTest: false,
    toolCards: false,
    allowGitPush: false,
    codeGraphEnabled: false,
    lspEnabled: false,
    artifactExportEnabled: false,
    codexSessions: "off",
    inheritEnv: false,
    executionBackend: "host"
  };
}export async function launchStructuredJob(
  config: CodexProConfig,
  store: JobStore,
  workspace: Pick<Workspace, "id" | "root">,
  id: string,
  deps: JobRunnerDeps = {},
  policyDocumentSha?: string
): Promise<JobRecord> {
  assertStructuredJobBackend(config);
  const original = await store.requireForWorkspace(id, workspace);
  assertWorkspaceRootIdentity(workspace, original.workspaceRootIdentity);
  const fingerprint = taskPolicyFingerprint(config, policyDocumentSha);
  const registration = producers.get(original.kind);
  if (!registration) throw new Error("No structured producer is registered for job kind " + original.kind + ".");
  const nonce = randomBytes(32).toString("hex");
  const generation = hashWorkerNonce(nonce);
  const ownerStart = processStartIdentity(process.pid);
  if (!ownerStart) throw new Error("Cannot verify structured job launcher identity.");
  const claimedAt = new Date().toISOString();
  const claim: JobWorkerIdentity = { pid: process.pid, startKey: ownerStart, nonceHash: generation, startedAt: claimedAt };
  // Persist exclusive admission before any runtime/owner/cancel side effect.
  await store.update(id, async record => {
    assertWorkspaceRootIdentity(workspace, record.workspaceRootIdentity);
    if (record.workspaceId !== workspace.id || record.generation !== original.generation || record.launchClaim || !["queued", "interrupted", "paused"].includes(record.state)) {
      throw new Error("Job launch raced with state or another launcher.");
    }
    if (record.state !== "queued" && !registration.resumable) throw new Error("Job does not support resume.");
    if (record.policyFingerprint ? record.policyFingerprint !== fingerprint : record.state !== "queued" || record.progress.completed > 0 || Boolean(record.worker) || Boolean(record.result)) {
      throw new Error("Job policy or authorization changed, or original evidence is missing. Start a new verification under the current policy.");
    }
    await store.readPayload(id);
    record.policyFingerprint = fingerprint;
    record.generation = generation;
    record.launchClaim = claim;
    record.worker = undefined;
    record.error = undefined;
    record.progress = { ...record.progress, phase: "starting", lastProgressAt: claimedAt };
    return record;
  });

  let child: ChildProcess | undefined;
  let spawnError: Error | undefined;
  try {
    // The per-job transaction excludes cancellation until spawn returns.
    // No worker can execute without the later running-state attestation.
    await store.update(id, async (record, verify) => {
      if (record.generation !== generation || !sameWorker(record.launchClaim, claim)) throw new Error("Job launch claim changed.");
      assertWorkspaceRootIdentity(workspace, record.workspaceRootIdentity);
      await store.saveRuntime(id, runtimeForJob(config, record), verify);
      await store.clearOwner(id, verify);
      await store.clearCancel(id, verify);
      await verify();
      assertWorkspaceRootIdentity(workspace, record.workspaceRootIdentity);
      child = (deps.spawnWorker ?? defaultSpawnWorker)(registration.workerEntrypoint, ["--job-dir", store.baseDir, "--job-id", id], workerEnv(nonce));
      child.on("error", error => { spawnError = error; });
      if (!child.pid) throw new Error("Structured job worker did not provide a pid.");
      child.unref();
      return record;
    });
    if (!child?.pid) throw new Error("Structured job worker did not provide a pid.");
    const pid = child.pid;
    const lookup = deps.processStartIdentity ?? processStartIdentity;
    const startKey = await waitForProcessStartIdentity(pid, lookup);
    if (!startKey || spawnError || child.exitCode !== null || child.signalCode !== null) throw new Error("Structured job worker identity could not be established.");
    const startedAt = new Date().toISOString();
    return await store.update(id, record => {
      assertWorkspaceRootIdentity(workspace, record.workspaceRootIdentity);
      if (record.generation !== generation || !sameWorker(record.launchClaim, claim) || record.policyFingerprint !== fingerprint) throw new Error("Job launch claim changed before worker attestation.");
      record.state = "running";
      record.launchClaim = undefined;
      record.worker = { pid, startedAt, nonceHash: generation, startKey };
      record.progress = { ...record.progress, phase: "starting", lastProgressAt: startedAt };
      return record;
    });
  } catch (error) {
    // Do not signal an unattested PID. A pre-claim child cannot run the
    // executor, and exits on a revoked claim or its bounded claim timeout.
    // A persistence error may have committed running state: reconcile instead
    // of overwriting a successful or canceled generation.
    try {
      await store.update(id, record => {
        if (record.generation === generation && sameWorker(record.launchClaim, claim)) {
          record.state = "interrupted";
          record.launchClaim = undefined;
          record.worker = undefined;
          record.error = "Job launch interrupted; worker execution not admitted.";
          record.progress = { ...record.progress, phase: "interrupted", message: record.error, lastProgressAt: new Date().toISOString() };
        }
        return record;
      });
    } catch { /* retain uncertain claim evidence */ }
    throw error;
  }
}

function sameWorker(a: JobWorkerIdentity | undefined, b: JobWorkerIdentity | undefined): boolean {
  return a === undefined ? b === undefined : Boolean(b && a.pid === b.pid && a.nonceHash === b.nonceHash && a.startKey === b.startKey && a.startedAt === b.startedAt);
}
function sameExecution(current: JobRecord, expected: JobRecord): boolean {
  return current.generation === expected.generation && sameWorker(current.worker, expected.worker) && sameWorker(current.launchClaim, expected.launchClaim);
}
function ownerMatchesWorker(record: JobRecord, owner: Awaited<ReturnType<JobStore["readOwner"]>>): boolean {
  if (!record.worker || !owner) return false;
  return owner.pid === record.worker.pid && owner.nonceHash === record.worker.nonceHash && owner.startKey === record.worker.startKey && owner.startedAt === record.worker.startedAt;
}
function workerMatches(record: JobRecord, owner: Awaited<ReturnType<JobStore["readOwner"]>>, currentStartKey: string | null): boolean {
  return ownerMatchesWorker(record, owner) && Boolean(currentStartKey) && currentStartKey === record.worker?.startKey;
}
function applyTerminal(record: JobRecord, terminal: JobTerminalResult): JobRecord {
  record.state = terminal.state;
  record.worker = undefined;
  record.launchClaim = undefined;
  record.error = terminal.error;
  record.result = terminal.result ?? record.result;
  record.progress = { ...record.progress, phase: terminal.state, message: terminal.error, lastProgressAt: terminal.at };
  return record;
}
function matchingTerminal(record: JobRecord, terminal: JobTerminalResult | null): terminal is JobTerminalResult {
  // Legacy terminal records are historical, not authority to overwrite a
  // running or resumable generation without an execution identity.
  return Boolean(terminal && (record.generation !== undefined
    ? terminal.generation === record.generation && !record.launchClaim
    : terminal.generation === undefined && ["completed", "failed", "canceled"].includes(record.state)));
}
function observedGone(worker: JobWorkerIdentity, deps: JobRunnerDeps): boolean {
  const alive = (deps.processAlive ?? jobProcessAlive)(worker.pid);
  if (!alive) return true;
  const actual = (deps.processStartIdentity ?? processStartIdentity)(worker.pid);
  return actual !== null && actual !== worker.startKey;
}

export async function reconcileJob(store: JobStore, id: string, deps: JobRunnerDeps = {}): Promise<JobRecord> {
  const record = await store.require(id);
  if (record.launchClaim) {
    if (!observedGone(record.launchClaim, deps)) return record;
    return store.update(id, current => {
      if (!sameExecution(current, record)) return current;
      current.state = "interrupted";
      current.launchClaim = undefined;
      current.error = "Job launcher exited before worker admission.";
      current.progress = { ...current.progress, phase: "interrupted", message: current.error, lastProgressAt: new Date().toISOString() };
      return current;
    });
  }
  const terminal = await store.readTerminal(id);
  if (matchingTerminal(record, terminal)) {
    if (record.state === terminal.state && !record.worker) return record;
    return store.update(id, async (current, verify) => {
      if (!sameExecution(current, record)) return current;
      const latest = await store.readTerminal(id);
      if (!matchingTerminal(current, latest)) return current;
      await store.clearOwner(id, verify);
      await store.clearCancel(id, verify);
      return applyTerminal(current, latest);
    });
  }
  if (record.state !== "running") return record;
  if (!record.worker) {
    return store.update(id, current => {
      if (current.state === "running" && sameExecution(current, record)) { current.state = "interrupted"; current.error = "Running job has no worker identity."; }
      return current;
    });
  }
  const lookup = deps.processStartIdentity ?? processStartIdentity;
  const currentStartKey = lookup(record.worker.pid);
  const owner = await store.readOwner(id).catch(() => null);
  const alive = (deps.processAlive ?? jobProcessAlive)(record.worker.pid);
  // Unavailable identity evidence is not proof of exit, even outside startup grace.
  if (alive && (currentStartKey === null || currentStartKey === record.worker.startKey)) return record;
  return store.update(id, async (current, verify) => {
    if (current.state !== "running" || !sameExecution(current, record)) return current;
    const latest = await store.readTerminal(id);
    if (matchingTerminal(current, latest)) {
      await store.clearOwner(id, verify);
      await store.clearCancel(id, verify);
      return applyTerminal(current, latest);
    }
    if (await store.cancelRequested(id, current.generation)) {
      const canceled: JobTerminalResult = { schemaVersion: 1, generation: current.generation, state: "canceled", at: new Date().toISOString() };
      await store.saveTerminal(id, canceled, verify);
      await store.clearOwner(id, verify);
      await store.clearCancel(id, verify);
      return applyTerminal(current, canceled);
    }
    current.state = "interrupted";
    current.error = owner && !workerMatches(record, owner, currentStartKey) ? "Job worker identity no longer matches." : "Job worker is no longer live with the recorded identity.";
    current.worker = undefined;
    current.progress = { ...current.progress, phase: "interrupted", message: current.error, lastProgressAt: new Date().toISOString() };
    return current;
  });
}

export async function cancelJob(store: JobStore, id: string, deps: JobRunnerDeps = {}): Promise<JobRecord> {
  const before = await store.require(id);
  const record = await reconcileJob(store, id, deps);
  if (before.state === "running" && record.state === "interrupted") throw new Error("Job worker identity changed or became interrupted; refusing to signal a possibly unrelated process.");
  return store.update(id, async (current, verify) => {
    if (!sameExecution(current, record)) throw new Error("Job execution changed before cancellation; reconcile current status.");
    if (["completed", "failed", "canceled"].includes(current.state)) return current;
    if (current.state === "running" && current.worker) {
      const owner = await store.readOwner(id).catch(() => null);
      const lookup = deps.processStartIdentity ?? processStartIdentity;
      if (!workerMatches(current, owner, lookup(current.worker.pid))) throw new Error("Job worker identity mismatch; refusing to signal a possibly unrelated process.");
      await store.requestCancel(id, current.generation, verify);
      await verify();
      if (!workerMatches(current, owner, lookup(current.worker.pid))) throw new Error("Job worker identity changed before signaling; cancellation remains requested.");
      const signaled = (deps.signalProcess ?? signalJobProcessTree)(current.worker.pid);
      // Signals need not imply exit. Keep cancellation requested if the
      // original worker is still live or exit cannot be verified.
      for (let attempt = 0; attempt < 30 && !observedGone(current.worker, deps); attempt++) {
        if (!signaled) break;
        await new Promise(resolve => setTimeout(resolve, 50));
      }
      if (!observedGone(current.worker, deps)) {
        current.progress = { ...current.progress, phase: "canceling", message: "Cancellation requested; worker exit not yet verified.", lastProgressAt: new Date().toISOString() };
        return current;
      }
    }
    const terminal: JobTerminalResult = { schemaVersion: 1, generation: current.generation, state: "canceled", at: new Date().toISOString() };
    await store.saveTerminal(id, terminal, verify);
    await store.clearOwner(id, verify);
    await store.clearCancel(id, verify);
    return applyTerminal(current, terminal);
  });
}

export async function resumeJob(
  config: CodexProConfig,
  store: JobStore,
  workspace: Pick<Workspace, "id" | "root">,
  id: string,
  deps: JobRunnerDeps = {},
  policyDocumentSha?: string
): Promise<JobRecord> {
  assertStructuredJobBackend(config);
  let record = await store.requireForWorkspace(id, workspace);
  assertWorkspaceRootIdentity(workspace, record.workspaceRootIdentity);
  record = await reconcileJob(store, id, deps);
  if (record.launchClaim || !["interrupted", "paused"].includes(record.state)) throw new Error("Job cannot resume from state " + record.state + ".");
  const fingerprint = taskPolicyFingerprint(config, policyDocumentSha);
  if (!record.policyFingerprint || record.policyFingerprint !== fingerprint) throw new Error("Job policy or authorization changed, or original evidence is missing. Start a new verification under the current policy.");
  return launchStructuredJob(config, store, workspace, id, deps, policyDocumentSha);
}

export function boundedJobRunnerError(error: unknown): string {
  return boundedJobText(error instanceof Error ? error.message : String(error), "Job error", 480) ?? "Job error";
}