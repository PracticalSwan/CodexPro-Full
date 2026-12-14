import { AsyncLocalStorage } from "node:async_hooks";

const locks = new Map<string, Promise<void>>();
interface LeaseScope {
  held: Set<string>;
  accepting: boolean;
  childrenTail: Promise<void>;
}
const heldResources = new AsyncLocalStorage<LeaseScope>();

function normalizeResource(value: string): string {
  const raw = String(value ?? "").replace(/[\r\n\0]+/g, " ").trim();
  if (!raw || raw.length > 2048) throw new Error("Lock resource must be 1-2048 characters.");
  return process.platform === "win32" ? raw.toLowerCase() : raw;
}

async function acquire(key: string): Promise<() => void> {
  const previous = locks.get(key) ?? Promise.resolve();
  let releaseCurrent!: () => void;
  const current = new Promise<void>((resolve) => { releaseCurrent = resolve; });
  locks.set(key, current);
  await previous;
  return () => {
    releaseCurrent();
    if (locks.get(key) === current) locks.delete(key);
  };
}

export async function withResourceLease<T>(resources: string[], task: () => Promise<T> | T): Promise<T> {
  const ordered = [...new Set(resources.map(normalizeResource))].sort();
  if (!ordered.length) return task();
  const context = heldResources.getStore();
  // AsyncLocalStorage can outlive the callback that created it. Only a
  // currently accepting scope may lend ownership to a nested invocation.
  const parent = context?.accepting ? context : undefined;
  const inherited = parent?.held ?? new Set<string>();
  const fresh = ordered.filter(resource => !inherited.has(resource));
  if (inherited.size && fresh.length) {
    const highestHeld = [...inherited].sort().at(-1)!;
    if (fresh.some(resource => resource < highestHeld)) {
      throw new Error("Nested resource lease would violate deterministic lock ordering.");
    }
  }

  // Each nested invocation borrows the parent's entire held set. Serialize
  // sibling callbacks within that scope (not unrelated top-level leases).
  // Reserve the child slot before awaiting, so parent cleanup can drain it.
  let previousChild = Promise.resolve();
  let releaseChild: (() => void) | undefined;
  if (parent) {
    previousChild = parent.childrenTail;
    parent.childrenTail = new Promise<void>(resolve => { releaseChild = resolve; });
  }
  const releases: Array<() => void> = [];
  const scope: LeaseScope = { held: new Set([...inherited, ...ordered]), accepting: true, childrenTail: Promise.resolve() };
  try {
    await previousChild;
    for (const resource of fresh) releases.push(await acquire(resource));
    return await heldResources.run(scope, task);
  } finally {
    // Do not admit new borrowers once the callback settles. Previously
    // admitted children finish under the original locks before release.
    scope.accepting = false;
    await scope.childrenTail;
    for (const release of releases.reverse()) release();
    releaseChild?.();
  }
}

export async function withWorkspaceLease<T>(
  workspaceId: string,
  resources: string[],
  task: () => Promise<T> | T
): Promise<T> {
  const workspace = normalizeResource(workspaceId);
  return withResourceLease(resources.map((resource) => `workspace:${workspace}:${normalizeResource(resource)}`), task);
}
