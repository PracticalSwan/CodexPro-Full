import type { CodexProConfig } from "../config.js";
import path from "node:path";
import { assertWorkspaceRootIdentity, validateAbsoluteWorkspaceRoot } from "../guard.js";
import { boundedJobText, hashWorkerNonce, normalizeJobProgress, sanitizeJobResult, type JobRecord } from "./types.js";
import { JobStore } from "./store.js";
import { STRUCTURED_JOB_ATTESTATION_GRACE_MS } from "./runner.js";

function arg(name: string): string {
  const index = process.argv.indexOf(name);
  const value = index >= 0 ? process.argv[index + 1] : undefined;
  if (!value) throw new Error(`${name} is required.`);
  return value;
}

export interface StructuredJobWorkerContext {
  id: string;
  store: JobStore;
  record: JobRecord;
  config: CodexProConfig;
  payload: Record<string, unknown>;
  appendOutput(value: unknown): Promise<void>;
  setProgress(progress: { phase?: string; completed?: number; total?: number; message?: string }): Promise<void>;
  cancelRequested(): Promise<boolean>;
}

export type StructuredJobWorkerExecutor = (context: StructuredJobWorkerContext) => Promise<Record<string, unknown>>;

async function waitForWorkerClaim(store: JobStore, id: string, nonceHash: string): Promise<JobRecord> {
  // Parent-side Windows StartTime attestation may require several bounded PowerShell probes on cold runners.
  // Keep this pre-claim window longer than the parent's worst-case identity probe budget. A child whose claim
  // is revoked or never attested cannot run the executor and exits here on a terminal record or this timeout.
  const attempts = Math.ceil(STRUCTURED_JOB_ATTESTATION_GRACE_MS / 50);
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    const record = await store.require(id);
    if (record.worker?.pid === process.pid && record.worker.nonceHash === nonceHash) return record;
    if (["completed", "failed", "canceled"].includes(record.state)) throw new Error(`Job became terminal before worker claim: ${record.state}.`);
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error("Timed out waiting for structured job worker claim.");
}export async function runStructuredJobWorker(executor: StructuredJobWorkerExecutor): Promise<void> {
  const jobDir = arg("--job-dir");
  const id = arg("--job-id");
  const rawNonce = String(process.env.CODEXPRO_JOB_WORKER_NONCE ?? "");
  const nonceHash = hashWorkerNonce(rawNonce);
  delete process.env.CODEXPRO_JOB_WORKER_NONCE;
  const store = new JobStore({ baseDir: jobDir });
  let record = await waitForWorkerClaim(store, id, nonceHash);
  const startKey = record.worker?.startKey;
  if (!startKey || record.worker?.pid !== process.pid || record.worker.nonceHash !== nonceHash) throw new Error("Structured job worker launch metadata does not match this worker.");
  const attestedAt = new Date().toISOString();
  await store.saveOwner(id, { pid: process.pid, startedAt: record.worker.startedAt, nonceHash, startKey, attestedAt });
  const config = await store.readRuntime(id);
  const payload = await store.readPayload(id);
  record = await store.update(id, (current) => {
    if (current.state !== "running") throw new Error(`Worker cannot start from job state ${current.state}.`);
    current.progress = { ...current.progress, phase: current.progress.phase === "starting" ? "running" : current.progress.phase, lastProgressAt: attestedAt };
    return current;
  });

  const context: StructuredJobWorkerContext = {
    id,
    store,
    record,
    config,
    payload,
    appendOutput: async (value) => {
      const appended = await store.appendOutput(id, value);
      if (appended.appendedBytes > 0) await store.update(id, (current) => { current.progress.lastProgressAt = new Date().toISOString(); return current; });
    },
    setProgress: async (progress) => {
      await store.update(id, (current) => {
        current.progress = normalizeJobProgress({ ...current.progress, ...progress }, new Date().toISOString());
        return current;
      });
    },
    // Cancellation is bound to this execution generation, so a request aimed at
    // an older or newer generation is never observed here.
    cancelRequested: () => store.cancelRequested(id, nonceHash)
  };
  // The terminal result and the record transition share one locked transaction.
  // A generation that reconciliation or cancellation already settled, or that a
  // resume replaced, is never overwritten by this worker.
  const settle = async (outcome: { state: "canceled" | "completed" | "failed"; at: string; result?: Record<string, unknown>; error?: string }): Promise<void> => {
    const observed = await store.require(id);
    if (observed.state !== "running" || observed.generation !== nonceHash) return;
    await store.update(id, async (current, verify) => {
      if (current.state !== "running" || current.generation !== nonceHash) return current;
      await store.saveTerminal(id, { schemaVersion: 1, generation: nonceHash, state: outcome.state, at: outcome.at, ...(outcome.result ? { result: outcome.result } : {}), ...(outcome.error ? { error: outcome.error } : {}) }, verify);
      current.state = outcome.state;
      current.worker = undefined;
      if (outcome.result) current.result = outcome.result;
      current.error = outcome.error;
      current.progress = { ...current.progress, phase: outcome.state, message: outcome.error, lastProgressAt: outcome.at };
      return current;
    });
  };
  try {
    assertWorkspaceRootIdentity({ root: record.workspaceRoot }, record.workspaceRootIdentity);
    if (path.relative(validateAbsoluteWorkspaceRoot(config.defaultRoot), record.workspaceRoot) !== "" ||
        !Array.isArray(config.allowedRoots) || config.allowedRoots.length !== 1 ||
        path.relative(validateAbsoluteWorkspaceRoot(config.allowedRoots[0]), record.workspaceRoot) !== "") {
      throw new Error("Job runtime workspace root does not match the recorded workspace.");
    }
    const result = sanitizeJobResult(await executor(context));
    assertWorkspaceRootIdentity({ root: record.workspaceRoot }, record.workspaceRootIdentity);
    await settle(await store.cancelRequested(id, nonceHash)
      ? { state: "canceled", at: new Date().toISOString() }
      : { state: "completed", at: new Date().toISOString(), result });
  } catch (error) {
    const message = boundedJobText(error instanceof Error ? error.message : String(error), "Job error", 480) ?? "Job failed";
    await settle({ state: "failed", at: new Date().toISOString(), error: message }).catch(() => undefined);
    throw error;
  } finally {
    // Only an execution this worker still owns may clear its attestation and
    // cancel request; a newer generation owns those files.
    const current = await store.require(id).catch(() => undefined);
    if (current?.generation === nonceHash) {
      await store.clearOwner(id);
      await store.clearCancel(id);
    }
  }
}