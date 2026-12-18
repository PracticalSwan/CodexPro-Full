import { createHash, randomUUID } from "node:crypto";
import { redactSensitiveText } from "../redact.js";
import type { OperationReceipt, OperationStartInput, OperationSummary } from "./types.js";
import { OperationStore } from "./store.js";
import { captureWorkspaceRootIdentity, assertWorkspaceRootIdentity, CodexProError, type Workspace } from "../guard.js";

function cleanKind(value: string): string {
  const kind = String(value ?? "").trim().toLowerCase().replace(/[^a-z0-9._-]+/g, "_").slice(0, 80);
  if (!kind) throw new Error("Operation kind is required.");
  return kind;
}

function idempotencyHash(workspaceId: string, kind: string, key: string): string {
  const raw = String(key ?? "");
  if (!raw || raw.length > 256 || /[\0\r\n]/.test(raw)) throw new Error("idempotency_key must be 1-256 characters without line breaks.");
  return createHash("sha256").update(workspaceId).update("\0").update(kind).update("\0").update(raw).digest("hex");
}

function operationIntentHash(intent: OperationStartInput["intent"]): string {
  if (!intent || typeof intent !== "object" || Array.isArray(intent)) throw new Error("An idempotency_key requires validated operation intent.");
  const canonical = JSON.stringify(intent, (_key, value) =>
    value && typeof value === "object" && !Array.isArray(value)
      ? Object.fromEntries(Object.keys(value).sort().map(key => [key, value[key]]))
      : value);
  return createHash("sha256").update("codexpro-operation-intent-v1\0").update(canonical).digest("hex");
}

function operationError(error: unknown): { code: string; message: string } {
  if (error instanceof Error) {
    return {
      code: error.name.replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 80) || "Error",
      message: redactSensitiveText(error.message).replace(/[\r\n\0]+/g, " ").slice(0, 480)
    };
  }
  return { code: "Error", message: redactSensitiveText(String(error)).replace(/[\r\n\0]+/g, " ").slice(0, 480) };
}

export interface OperationExecution<T> {
  receipt: OperationReceipt;
  replayed: boolean;
  result?: T;
}

export class OperationManager {
  readonly workspaceId: string;
  private readonly workspaceRootIdentity: string;
  constructor(
    private readonly store: OperationStore,
    private readonly workspace: Pick<Workspace, "id" | "root">
  ) {
    this.workspaceId = workspace.id;
    this.workspaceRootIdentity = captureWorkspaceRootIdentity(workspace);
  }
  async start(input: OperationStartInput): Promise<OperationReceipt> {
    const kind = cleanKind(input.kind);
    const hash = input.idempotencyKey !== undefined ? idempotencyHash(this.workspaceId, kind, input.idempotencyKey) : undefined;
    const intentHash = hash ? operationIntentHash(input.intent) : undefined;
    return this.store.transaction(this.workspaceId, async save => {
      const identity = this.workspaceRootIdentity;
      assertWorkspaceRootIdentity(this.workspace, identity);
      const inventory = await this.store.list(this.workspaceId, true);
      if (hash) {
        const existing = await this.store.findByIdempotencyHash(this.workspaceId, kind, hash, inventory);
        if (existing) {
          assertWorkspaceRootIdentity(this.workspace, existing.workspaceRootIdentity);
          if (!existing.intentHash || existing.intentHash !== intentHash) {
            throw new Error(`Idempotency key conflict for operation ${existing.id}: ${existing.intentHash ? "request intent differs" : "historical intent is unverified"}. Reconcile the original operation; no mutation was repeated.`);
          }
          return { ...existing, reused: true };
        }
      }
      const unfinished = inventory.filter(receipt => receipt.state === "started");
      if (unfinished.length >= this.store.maxReceipts) {
        throw new Error("Unfinished operation receipt capacity reached; reconcile existing operations before admitting new mutations.");
      }
      assertWorkspaceRootIdentity(this.workspace, identity);
      const now = new Date().toISOString();
      const receipt: OperationReceipt = {
        schemaVersion: 1,
        id: `op_${randomUUID()}`,
        workspaceId: this.workspaceId,
        workspaceRootIdentity: identity,
        kind,
        state: "started",
        ...(hash ? { idempotencyKeyHash: hash, intentHash } : {}),
        startedAt: now,
        updatedAt: now,
        ...(input.initialSummary ? { summary: input.initialSummary } : {})
      };
      return save(receipt);
    });
  }

  async complete(id: string, summary: OperationSummary = {}): Promise<OperationReceipt> {
    return this.store.transaction(this.workspaceId, async save => {
      const current = await this.requireStatus(id);
      if (current.workspaceRootIdentity !== this.workspaceRootIdentity) throw new Error("Operation workspace root identity does not match this manager.");
      if (current.state === "completed") return { ...current, reused: true };
      if (current.state === "failed") throw new Error(`Operation ${id} is already failed.`);
      return save({
        ...current,
        state: "completed",
        updatedAt: new Date().toISOString(),
        summary,
        error: undefined,
        reused: undefined
      });
    });
  }
  async fail(id: string, error: unknown, summary?: OperationSummary): Promise<OperationReceipt> {
    return this.store.transaction(this.workspaceId, async save => {
      const current = await this.requireStatus(id);
      if (current.workspaceRootIdentity !== this.workspaceRootIdentity) throw new Error("Operation workspace root identity does not match this manager.");
      if (current.state !== "started") return { ...current, reused: true };
      return save({
        ...current,
        state: "failed",
        updatedAt: new Date().toISOString(),
        error: operationError(error),
        ...(summary ? { summary } : {}),
        reused: undefined
      });
    });
  }

  async status(id: string): Promise<OperationReceipt | null> {
    return this.store.get(this.workspaceId, id);
  }

  /**
   * Reconciles an existing receipt for one idempotency key before side-effect
   * gating (command approval) runs: callers replay existing receipts honestly
   * through execute() instead of requesting a fresh approval for an operation
   * that already ran or already failed. Conflicting or retired keys throw the
   * same reconciliation errors execute() would raise, so callers may fall
   * through and surface them identically.
   */
  async findReconcilableReceipt(kind: string, idempotencyKey: string): Promise<OperationReceipt | null> {
    const kindClean = cleanKind(kind);
    const hash = idempotencyHash(this.workspaceId, kindClean, idempotencyKey);
    return this.store.findByIdempotencyHash(this.workspaceId, kindClean, hash);
  }

  private async requireStatus(id: string): Promise<OperationReceipt> {
    const receipt = await this.status(id);
    if (!receipt) throw new Error(`Unknown operation id: ${id}`);
    return receipt;
  }

  async execute<T>(
    input: OperationStartInput,
    task: (operationId: string) => Promise<T>,
    summarize: (result: T) => OperationSummary = () => ({})
  ): Promise<OperationExecution<T>> {
    const started = await this.start(input);
    if (started.reused) return { receipt: started, replayed: true };
    let result: T;
    try {
      assertWorkspaceRootIdentity(this.workspace, started.workspaceRootIdentity);
      result = await task(started.id);
    } catch (error) {
      if (error instanceof OperationReceiptUnconfirmedError && error.operationId === started.id) throw error;
      // A failed task may already have changed its target. Failure records the
      // observed error, not proof of rollback or absence of effects.
      try { await this.fail(started.id, error); } catch {}
      throw error;
    }
    // The change is applied past this point: a receipt failure must never report it as failed.
    // The receipt stays started, so a retry surfaces it for reconciliation instead of repeating.
    try {
      const receipt = await this.complete(started.id, summarize(result));
      return { receipt, replayed: false, result };
    } catch (error) {
      throw new OperationReceiptUnconfirmedError(started.id, error);
    }
  }
}

/** The task mutated the workspace; only its receipt could not be completed. */
export class OperationReceiptUnconfirmedError extends Error {
  readonly operationId: string;
  constructor(operationId: string, cause: unknown) {
    super(`Operation ${operationId} was applied, but its receipt could not be completed. Reconcile the receipt before retrying; do not repeat the change.`);
    this.name = "OperationReceiptUnconfirmedError";
    this.operationId = operationId;
    this.cause = cause;
  }
}

/**
 * Honest replay gate for callers that surface a reused receipt directly (such
 * as the entry operations). Reusing a key must return the existing operation
 * instead of repeating the mutation, but only a completed receipt may be
 * presented as an ordinary success: a failed receipt must surface its recorded
 * error, and an unfinished (started) receipt has an unknown outcome — including
 * an applied-but-unverified move — that requires reconciliation. Both are
 * refused here so a caller can never mistake them for a fresh success, and the
 * mutation is never repeated or performed.
 */
export function assertCompletedReplay(receipt: OperationReceipt): void {
  if (receipt.state === "completed") return;
  if (receipt.state === "failed") {
    const recorded = receipt.error
      ? ` (recorded error ${receipt.error.code}: ${receipt.error.message})`
      : " (no recorded error summary)";
    throw new CodexProError(`Replayed operation ${receipt.id} was recorded as failed${recorded}; the mutation was not repeated. Inspect actual target state and reconcile any partial effects before using a new idempotency key.`);
  }
  throw new CodexProError(`Replayed operation ${receipt.id} is still started (unfinished; outcome unknown), so the mutation was not repeated and the receipt requires reconciliation. Inspect the workspace and the receipt before retrying.`);
}
