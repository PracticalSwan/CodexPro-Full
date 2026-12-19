// Coverage for the command approval store and its loopback confirmation
// fallback (src/approvalOps.ts, record schema v2). Binding mismatches must
// fail closed across command, tool type, cwd, execution arguments, target
// identities and policy; consumption must be one-time AND require the
// operator's affirmative decision plus live target re-verification inside the
// record lock; expiry must be honored; and the local confirmation page must
// be loopback-only with a single decision. All state records live under a
// redirected CODEXPRO_HOME inside a run-owned fixture.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { readStateJson, withStateRecordLock, writeStateJsonAtomic } from "../dist/stateRecord.js";
import {
  approvalsStateDir,
  assertApprovalConsumable,
  consumeApproval,
  createHookCommandApproval,
  denyApproval,
  expireSweep,
  findApprovedUnconsumedByBinding,
  MAX_ACTIVE_APPROVAL_CONFIRMATIONS,
  startApprovalConfirmationServer
} from "../dist/approvalOps.js";
import { captureDirectoryIdentity, captureFileObjectIdentity, captureWorkspaceRootIdentity } from "../dist/guard.js";
import { fixtureDir, removeFixtureLink } from "./smoke-fixtures.mjs";

const base = await fixtureDir("codexpro-approvals-");
const home = path.join(base, "home");
const root = path.join(base, "workspace");
await fs.mkdir(home, { recursive: true });
await fs.mkdir(root, { recursive: true });

const previousHome = process.env.CODEXPRO_HOME;
process.env.CODEXPRO_HOME = home;
// Node's fetch follows browser forbidden-header rules for Origin, so the
// decision POSTs go through node:http to exercise the server's origin check.
const postDecision = (session, decision, { includeOrigin = true } = {}) => new Promise((resolve, reject) => {
  const target = new URL(session.url);
  const headers = { "content-type": "application/x-www-form-urlencoded" };
  if (includeOrigin) headers.origin = `${target.protocol}//${target.host}`;
  const req = http.request(target, { method: "POST", headers }, res => {
    let text = "";
    res.on("data", chunk => { text += chunk; });
    res.on("end", () => resolve({ status: res.statusCode, text }));
  });
  req.on("error", reject);
  req.end(`decision=${decision}`);
});
try {
  const identity = captureWorkspaceRootIdentity({ root });
  const policyFingerprint = createHash("sha256").update("fixture workspace policy v1").digest("hex");
  const COMMAND = "git reset --hard HEAD";
  const EXEC_ARGS = { timeoutMs: 30000, sessionId: null };
  const markerTarget = { path: path.join(root, "marker.txt"), kind: "absent", identity: null, sha256: null, sizeBytes: null };
  const binding = { command: COMMAND, root, identity, policySha256: null, toolName: "bash", cwd: root, executionArguments: EXEC_ARGS, targets: [markerTarget], contextSha256: null, runtimeName: "native-bash", accessProfile: "full" };
  const createInput = { root, identity, toolName: "bash", cwd: root, executionArguments: EXEC_ARGS, command: COMMAND, dialect: "sh", targets: [markerTarget], affected: ["."], policySha256: null, contextSha256: null, runtimeName: "native-bash", accessProfile: "full", category: "git_history_rewrite", reason: "Working-tree rewrite requires explicit approval." };
  // Consumption requires the operator's affirmative page decision, so every
  // direct-consume probe first approves through the real loopback page.
  const pageApprove = async approvalId => {
    const approveSession = await startApprovalConfirmationServer(approvalId);
    try {
      const decided = await postDecision(approveSession, "approve");
      assert.equal(decided.status, 200, `approval page POST failed: ${decided.text}`);
    } finally {
      approveSession.close();
    }
  };

  console.log("[approvals] creation shape and default ttl");
  const approval = await createHookCommandApproval(createInput);
  assert.match(approval.approvalId, /^appr_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  assert.match(approval.confirmPath, new RegExp(`^/approvals/${approval.approvalId}/confirm/[0-9a-f]{32}$`));
  const ttlMs = Date.parse(approval.expiresAt) - Date.now();
  assert(ttlMs > 590_000 && ttlMs <= 600_000, `default ttl must be 600 s, got ${ttlMs} ms`);
  assert.equal(approvalsStateDir(), path.join(home, "approvals"), "state home redirection must be honored");
  await assertApprovalConsumable(approval.approvalId, binding);

  console.log("[approvals] one-time consumption");
  await pageApprove(approval.approvalId);
  const consumed = await consumeApproval(approval.approvalId, binding);
  assert.equal(consumed.outcome, "approved");
  assert.equal(consumed.confirmToken, undefined, "resolved records must not retain the confirmation token");
  assert.equal(Object.hasOwn(consumed, "confirmPath"), false, "resolved records must not retain the credential-bearing confirmation path");
  const consumedRaw = await readStateJson(path.join(home, "approvals", "resolved", `${approval.approvalId}.json`), 1_048_576);
  assert.equal(Object.hasOwn(consumedRaw, "confirmToken"), false);
  assert.equal(Object.hasOwn(consumedRaw, "confirmPath"), false);
  await assert.rejects(() => consumeApproval(approval.approvalId, binding), /already approved/, "replay must fail");
  await assert.rejects(() => assertApprovalConsumable(approval.approvalId, binding), /already approved/);

  console.log("[approvals] binding mismatches fail closed");
  const bound = await createHookCommandApproval(createInput);
  const id = bound.approvalId;
  await assert.rejects(() => assertApprovalConsumable(id, { ...binding, command: "git reset --hard HEAD~1" }), /command does not match/);
  await assert.rejects(() => assertApprovalConsumable(id, { ...binding, root: path.join(base, "other-root") }), /workspace root does not match/);
  await assert.rejects(() => assertApprovalConsumable(id, { ...binding, identity: "f".repeat(64) }), /identity does not match/);
  await assert.rejects(() => assertApprovalConsumable(id, { ...binding, identity: "not-hex" }), /sha256 hex/);
  await assert.rejects(() => assertApprovalConsumable(id, { ...binding, policySha256: policyFingerprint }), /policy fingerprint does not match/);
  await assert.rejects(() => assertApprovalConsumable(id, { ...binding, toolName: "start_workspace_process" }), /tool type does not match/);
  await assert.rejects(() => assertApprovalConsumable(id, { ...binding, cwd: path.join(base, "other-root") }), /working directory does not match/);
  await assert.rejects(() => assertApprovalConsumable(id, { ...binding, executionArguments: { timeoutMs: 45000, sessionId: null } }), /execution arguments do not match/);
  await assert.rejects(() => assertApprovalConsumable(id, { ...binding, targets: [{ ...markerTarget, path: path.join(root, "other.txt") }] }), /bound target identities do not match/);
  // Case-only spelling changes cannot substitute a different reviewed target.
  await assert.rejects(() => assertApprovalConsumable(id, { ...binding, targets: [{ ...markerTarget, path: path.join(root, "Marker.txt") }] }), /bound target identities do not match/);

  const policyBound = await createHookCommandApproval({ ...createInput, policySha256: policyFingerprint });
  await assertApprovalConsumable(policyBound.approvalId, { ...binding, policySha256: policyFingerprint });
  await assert.rejects(() => assertApprovalConsumable(policyBound.approvalId, { ...binding, policySha256: null }), /bound to a workspace policy fingerprint/);
  await assert.rejects(() => assertApprovalConsumable(policyBound.approvalId, { ...binding, policySha256: "a".repeat(64) }), /policy fingerprint does not match/);

  const forged = `appr_${randomUUID()}`;
  await assert.rejects(() => assertApprovalConsumable(forged, binding), /unknown approval id/);
  await assert.rejects(() => consumeApproval(forged, binding), /unknown approval id/);
  await assert.rejects(() => assertApprovalConsumable("garbage", binding), /invalid or forged approval id/);
  await assert.rejects(() => consumeApproval("../../etc/passwd"), /invalid or forged approval id/, "path-shaped ids must be rejected before any filesystem use");

  console.log("[approvals] creation validates fields and bounds");
  await assert.rejects(() => createHookCommandApproval({ ...createInput, command: undefined }), /exact command/);
  await assert.rejects(() => createHookCommandApproval({ ...createInput, command: "" }), /exact command/);
  await assert.rejects(() => createHookCommandApproval({ ...createInput, command: "x".repeat(100_001) }), /bash safety bound/);
  await assert.rejects(() => createHookCommandApproval({ ...createInput, root: "relative/path" }), /fully qualified native/);
  await assert.rejects(() => createHookCommandApproval({ ...createInput, identity: "deadbeef" }), /sha256 hex/);
  await assert.rejects(() => createHookCommandApproval({ ...createInput, identity: null }), /sha256 hex/);
  await assert.rejects(() => createHookCommandApproval({ ...createInput, dialect: "lua" }), /dialect must be/);
  await assert.rejects(() => createHookCommandApproval({ ...createInput, toolName: "hooks" }), /toolName must be/);
  await assert.rejects(() => createHookCommandApproval({ ...createInput, cwd: "relative/cwd" }), /fully qualified native/);
  await assert.rejects(() => createHookCommandApproval({ ...createInput, executionArguments: { deep: { nested: true } } }), /must be a string, number, boolean or null/);
  await assert.rejects(() => createHookCommandApproval({ ...createInput, targets: [] }), /at least one bound target identity/);
  await assert.rejects(() => createHookCommandApproval({ ...createInput, targets: ["src/../marker.txt"] }), /malformed binding target/);
  await assert.rejects(() => createHookCommandApproval({ ...createInput, targets: [{ ...markerTarget, kind: "symlink" }] }), /kind must be/);
  await assert.rejects(() => createHookCommandApproval({ ...createInput, targets: [{ ...markerTarget, sha256: "zz" }] }), /sha256 hex digest/);
  await assert.rejects(() => createHookCommandApproval({ ...createInput, targets: [{ ...markerTarget, path: path.join(root, "a.txt") }, { ...markerTarget, path: path.join(root, "a.txt") }] }), /duplicate canonical binding target/);
  await assert.rejects(() => createHookCommandApproval({ ...createInput, affected: [] }), /at least one affected entry/);
  await assert.rejects(() => createHookCommandApproval({ ...createInput, category: "" }), /consequence category/);
  await assert.rejects(() => createHookCommandApproval({ ...createInput, reason: "  " }), /classification reason/);
  await assert.rejects(() => createHookCommandApproval({ ...createInput, ttlMs: 50 }), /ttlMs must be an integer/);
  await assert.rejects(() => createHookCommandApproval({ ...createInput, ttlMs: 3_600_001 }), /ttlMs must be an integer/);
  await assert.rejects(() => createHookCommandApproval({ ...createInput, operationId: "bad id!" }), /operation id/);
  const bounded = await createHookCommandApproval({ ...createInput, ttlMs: 60_000, operationId: "op_9a47c2ee-1111-4222-8333-444455556666" });
  const boundedTtl = Date.parse(bounded.expiresAt) - Date.now();
  assert(boundedTtl > 59_000 && boundedTtl <= 60_000, `minimum ttl must be honored, got ${boundedTtl} ms`);
  // A tampered identity must be rejected against the live workspace root.
  await assert.rejects(() => createHookCommandApproval({ ...createInput, identity: "e".repeat(64) }), /identity|workspace root/i);

  console.log("[approvals] two approvals for one command stay independent");
  const first = await createHookCommandApproval(createInput);
  const second = await createHookCommandApproval(createInput);
  assert.notEqual(first.approvalId, second.approvalId);
  await pageApprove(first.approvalId);
  await pageApprove(second.approvalId);
  await consumeApproval(first.approvalId, binding);
  await assertApprovalConsumable(second.approvalId, binding);
  await consumeApproval(second.approvalId, binding);
  await assert.rejects(() => consumeApproval(second.approvalId, binding), /already approved/);

  console.log("[approvals] approvals bind to the requesting connection");
  // Two server-minted connection identities; the same exact command from the
  // second connection must never find or consume the first connection's
  // approval (PI-2 cross-connection isolation).
  const CONN_A = randomUUID();
  const CONN_B = randomUUID();
  await assert.rejects(() => createHookCommandApproval({ ...createInput, connectionId: "not-a-uuid" }), /connection id/);
  const boundA = await createHookCommandApproval({ ...createInput, connectionId: CONN_A });
  const boundB = await createHookCommandApproval({ ...createInput, connectionId: CONN_B });
  await pageApprove(boundA.approvalId);
  await pageApprove(boundB.approvalId);
  const otherLookup = await findApprovedUnconsumedByBinding({ ...binding, connectionId: CONN_B });
  assert.notEqual(otherLookup, boundA.approvalId, "another connection must not find the first connection's approval");
  const ownLookup = await findApprovedUnconsumedByBinding({ ...binding, connectionId: CONN_A });
  assert.equal(ownLookup, boundA.approvalId, "the approved retry must be found for its own connection");
  await assert.rejects(() => consumeApproval(boundA.approvalId, binding), /requesting connection/, "a binding without the connection identity must be refused");
  await assert.rejects(() => consumeApproval(boundA.approvalId, { ...binding, connectionId: CONN_B }), /requesting connection/, "another connection's binding must be refused");
  await consumeApproval(boundA.approvalId, { ...binding, connectionId: CONN_A });
  // A legacy record created before connection binding stays consumable only
  // by a binding that also presents no connection identity.
  const legacy = await createHookCommandApproval(createInput);
  await pageApprove(legacy.approvalId);
  await assert.rejects(() => consumeApproval(legacy.approvalId, { ...binding, connectionId: CONN_A }), /requesting connection/, "a connection-tagged binding must not consume a legacy record");
  await consumeApproval(legacy.approvalId, binding);
  await consumeApproval(boundB.approvalId, { ...binding, connectionId: CONN_B });
  await assert.rejects(() => consumeApproval(boundB.approvalId, { ...binding, connectionId: CONN_B }), /already approved/, "replay stays refused after connection-bound consumption");

  console.log("[approvals] expiry is enforced and swept");
  await assert.rejects(() => createHookCommandApproval({ ...createInput, ttlMs: 50 }), /ttlMs/);
  const backdate = async approvalId => {
    const pendingFile = path.join(home, "approvals", "pending", `${approvalId}.json`);
    const lockFile = path.join(home, "approvals", "locks", `${approvalId}.lock`);
    await withStateRecordLock(lockFile, async assertOwned => {
      const raw = await readStateJson(pendingFile, 1_048_576);
      await writeStateJsonAtomic(pendingFile, { ...raw, expiresAt: new Date(Date.now() - 1_000).toISOString() }, 1_048_576, assertOwned);
    });
  };
  const shortLived = await createHookCommandApproval({ ...createInput, ttlMs: 60_000 });
  await backdate(shortLived.approvalId);
  await assert.rejects(() => assertApprovalConsumable(shortLived.approvalId, binding), /expired/);
  await assert.rejects(() => consumeApproval(shortLived.approvalId, binding), /expired/);
  assert.equal(await fs.access(path.join(home, "approvals", "pending", `${shortLived.approvalId}.json`)).then(() => "present", () => "gone"), "gone");
  const resolvedRaw = await readStateJson(path.join(home, "approvals", "resolved", `${shortLived.approvalId}.json`), 1_048_576);
  assert.equal(resolvedRaw.outcome, "expired");
  const sweepIdle = await expireSweep();
  assert.equal(sweepIdle.expired, 0, "sweep must not touch unexpired records");
  const swept = await createHookCommandApproval({ ...createInput, ttlMs: 60_000 });
  await backdate(swept.approvalId);
  const sweep = await expireSweep();
  assert.equal(sweep.expired, 1, `the expired record must be swept, got ${JSON.stringify(sweep)}`);
  await assert.rejects(() => assertApprovalConsumable(swept.approvalId, binding), /already expired/);

  console.log("[approvals] denial is recorded and blocks consumption");
  const denied = await createHookCommandApproval(createInput);
  const denial = await denyApproval(denied.approvalId);
  assert.equal(denial.outcome, "denied");
  await assert.rejects(() => consumeApproval(denied.approvalId, binding), /denied/, "consumption must refuse denied approvals");
  await assert.rejects(() => assertApprovalConsumable(denied.approvalId, binding), /denied/);
  await assert.rejects(() => denyApproval(denied.approvalId), /denied/);

  console.log("[approvals] loopback confirmation approves once");
  const pageCommand = "echo '<script>alert(\"xss\")</script>'";
  const pageTargetPath = path.join(root, "draft.txt");
  const pageTarget = { path: pageTargetPath, kind: "absent", identity: null, sha256: null, sizeBytes: null };
  const pageBinding = { ...binding, command: pageCommand, targets: [pageTarget] };
  const pageApproval = await createHookCommandApproval({
    ...createInput,
    command: pageCommand,
    targets: [pageTarget],
    affected: ["draft.txt"],
    category: "shell_wrapper",
    reason: "Wrapped shell command needs review."
  });
  const session = await startApprovalConfirmationServer(pageApproval.approvalId);
  try {
    assert.equal(new URL(session.url).protocol, "http:");
    assert.equal(new URL(session.url).hostname, "127.0.0.1", "the confirmation server must be loopback-only");
    const page = await (await fetch(session.url)).text();
    assert(page.includes("Command approval required"));
    assert(!page.includes("<script"), "command text must be HTML-escaped");
    assert(page.includes("&lt;script&gt;"));
    assert(page.includes(pageTargetPath));
    assert(page.includes("draft.txt"), "the page must show the actual affected path");
    assert(page.includes("shell_wrapper"));
    assert(page.includes("Wrapped shell command needs review."));
    assert(page.includes("Approve once") && page.includes("Deny"));
    assert(page.includes("native-bash") && page.includes("Access profile"));
    assert(page.includes("Approval records a decision; it does not run the command."));
    const wrongToken = await fetch(`${new URL(session.url).origin}/approvals/${pageApproval.approvalId}/confirm/${"0".repeat(32)}`);
    assert.equal(wrongToken.status, 404, "a wrong token must not disclose the page");
    const noOrigin = await postDecision(session, "approve", { includeOrigin: false });
    assert.equal(noOrigin.status, 403, "POST without a matching browser origin must be refused");
    const decided = await postDecision(session, "approve");
    assert.equal(decided.status, 200);
    assert.equal(await session.decision, "approved");
    assert.ok(decided.text.includes("No command has been started by this page."));
  } finally {
    session.close();
  }
  await assert.rejects(() => fetch(session.url), undefined, "the confirmation server must close after the decision");
  await assertApprovalConsumable(pageApproval.approvalId, pageBinding);
  const pageConsumed = await consumeApproval(pageApproval.approvalId, pageBinding);
  assert.equal(pageConsumed.outcome, "approved");
  await assert.rejects(() => consumeApproval(pageApproval.approvalId, pageBinding), /already approved/, "second consumption must fail");

  console.log("[approvals] loopback denial blocks consumption");
  const denyPage = await createHookCommandApproval(createInput);
  const denySession = await startApprovalConfirmationServer(denyPage.approvalId);
  try {
    const decided = await postDecision(denySession, "deny");
    assert.equal(decided.status, 200);
    assert.equal(await denySession.decision, "denied");
  } finally {
    denySession.close();
  }
  await assert.rejects(() => consumeApproval(denyPage.approvalId, binding), /denied/, "denial must be recorded and refuse consumption");
  const deniedResolved = await readStateJson(path.join(home, "approvals", "resolved", `${denyPage.approvalId}.json`), 1_048_576);
  assert.equal(deniedResolved.outcome, "denied");

  console.log("[approvals] target pinning: content change voids, undecided never consumes");
  const pinTargetPath = path.join(root, "pinned.txt");
  await fs.writeFile(pinTargetPath, "v1", "utf8");
  const pinTarget = { path: pinTargetPath, kind: "file", identity: captureFileObjectIdentity(pinTargetPath), sha256: createHash("sha256").update("v1", "utf8").digest("hex"), sizeBytes: 2 };
  const pinCommand = "git clean -f pinned.txt";
  const pinBinding = { ...binding, command: pinCommand, targets: [pinTarget] };
  const pinInput = { ...createInput, command: pinCommand, targets: [pinTarget], affected: ["pinned.txt"] };
  const pinned = await createHookCommandApproval(pinInput);
  await pageApprove(pinned.approvalId);
  await fs.writeFile(pinTargetPath, "v2", "utf8");
  await assert.rejects(() => consumeApproval(pinned.approvalId, pinBinding), /modified/, "content change since approval must void the approval");
  const voidedRaw = await readStateJson(path.join(home, "approvals", "resolved", `${pinned.approvalId}.json`), 1_048_576);
  assert.equal(voidedRaw.outcome, "denied", "a voided approval must be resolved, not left pending");
  assert.equal(voidedRaw.voidReason, "target modified since approval");
  await fs.writeFile(pinTargetPath, "v1", "utf8");
  const pinnedOk = await createHookCommandApproval(pinInput);
  await pageApprove(pinnedOk.approvalId);
  const pinnedConsumed = await consumeApproval(pinnedOk.approvalId, pinBinding);
  assert.equal(pinnedConsumed.outcome, "approved", "unchanged pinned content consumes once");
  const undecided = await createHookCommandApproval(pinInput);
  await assert.rejects(() => consumeApproval(undecided.approvalId, pinBinding), /not been affirmatively approved/, "an undecided pending record must never be consumable");
  await assertApprovalConsumable(undecided.approvalId, pinBinding);
  await denyApproval(undecided.approvalId);

  console.log("[approvals] native identity rejects linked approval paths");
  const identityDir = path.join(root, "identity-real");
  const identityAlias = path.join(root, "identity-alias");
  const identityFile = path.join(identityDir, "witness.txt");
  await fs.mkdir(identityDir);
  await fs.writeFile(identityFile, "identity witness", { flag: "wx" });
  const originalIdentity = captureFileObjectIdentity(identityFile);
  await fs.symlink(identityDir, identityAlias, process.platform === "win32" ? "junction" : "dir");
  try {
    assert.throws(() => captureFileObjectIdentity(path.join(identityAlias, "witness.txt")), /identity|linked/i,
      "approval binding must reject a file reached through a linked ancestor");
    assert.throws(() => captureDirectoryIdentity(identityAlias), /identity|linked/i);
    assert.equal(captureFileObjectIdentity(identityFile), originalIdentity);
    assert.equal(await fs.readFile(identityFile, "utf8"), "identity witness");
  } finally {
    await removeFixtureLink(base, "workspace/identity-alias", identityDir);
  }

  console.log("[approvals] directory identity pinning voids on replacement");
  const dirTargetPath = path.join(root, "pinned-dir");
  await fs.mkdir(dirTargetPath, { recursive: true });
  const dirCommand = "git clean -fd pinned-dir";
  const dirTarget = { path: dirTargetPath, kind: "directory", identity: captureDirectoryIdentity(dirTargetPath), sha256: null, sizeBytes: null };
  const dirBinding = { ...binding, command: dirCommand, targets: [dirTarget] };
  const dirInput = { ...createInput, command: dirCommand, targets: [dirTarget], affected: ["pinned-dir"] };
  const dirApproval = await createHookCommandApproval(dirInput);
  await pageApprove(dirApproval.approvalId);
  await fs.rm(dirTargetPath, { recursive: true, force: true });
  await fs.mkdir(dirTargetPath, { recursive: true });
  await assert.rejects(() => consumeApproval(dirApproval.approvalId, dirBinding), /replaced/, "a replaced directory must void the approval");
  const dirVoided = await readStateJson(path.join(home, "approvals", "resolved", `${dirApproval.approvalId}.json`), 1_048_576);
  assert.equal(dirVoided.outcome, "denied");
  assert.equal(dirVoided.voidReason, "target modified since approval");

  console.log("[approvals] malformed record identity, decision form and concurrent consumption");
  const malformed = await createHookCommandApproval(createInput);
  const malformedFile = path.join(home, "approvals", "pending", `${malformed.approvalId}.json`);
  const malformedLock = path.join(home, "approvals", "locks", `${malformed.approvalId}.lock`);
  await withStateRecordLock(malformedLock, async assertOwned => {
    const raw = await readStateJson(malformedFile, 1_048_576);
    await writeStateJsonAtomic(malformedFile, { ...raw, id: `appr_${randomUUID()}` }, 1_048_576, assertOwned);
  });
  const malformedRejected = await assertApprovalConsumable(malformed.approvalId, binding).then(() => false, () => true);

  const ambiguous = await createHookCommandApproval(createInput);
  const ambiguousSession = await startApprovalConfirmationServer(ambiguous.approvalId);
  let ambiguousStatus;
  try {
    const response = await postDecision(ambiguousSession, "approve&decision=deny");
    ambiguousStatus = response.status;
  } finally {
    ambiguousSession.close();
  }
  const concurrent = await createHookCommandApproval(createInput);
  await pageApprove(concurrent.approvalId);
  const outcomes = await Promise.allSettled([
    consumeApproval(concurrent.approvalId, binding),
    consumeApproval(concurrent.approvalId, binding)
  ]);
  assert.equal(outcomes.filter(result => result.status === "fulfilled").length, 1);
  assert.equal(outcomes.filter(result => result.status === "rejected").length, 1);
  assert.deepEqual({ malformedRejected, ambiguousStatus }, { malformedRejected: true, ambiguousStatus: 400 });

  console.log("[approvals] decision marker integrity and expiry during target revalidation");
  const missingTimestamp = await createHookCommandApproval(createInput);
  await withStateRecordLock(path.join(home, "approvals", "locks", missingTimestamp.approvalId + ".lock"), async assertOwned => {
    const file = path.join(home, "approvals", "pending", missingTimestamp.approvalId + ".json");
    const raw = await readStateJson(file, 1_048_576);
    await writeStateJsonAtomic(file, { ...raw, decision: "approved" }, 1_048_576, assertOwned);
  });
  const missingTimestampRejected = await assertApprovalConsumable(missingTimestamp.approvalId, binding).then(() => false, () => true);

  const expiryRace = await createHookCommandApproval(pinInput);
  await pageApprove(expiryRace.approvalId);
  const expiryAt = Date.now() + 2500;
  await withStateRecordLock(path.join(home, "approvals", "locks", expiryRace.approvalId + ".lock"), async assertOwned => {
    const file = path.join(home, "approvals", "pending", expiryRace.approvalId + ".json");
    const raw = await readStateJson(file, 1_048_576);
    await writeStateJsonAtomic(file, { ...raw, expiresAt: new Date(expiryAt).toISOString() }, 1_048_576, assertOwned);
  });
  const originalOpen = fs.open;
  let reachedTarget = false;
  let expiredDuringValidation;
  try {
    fs.open = async (...args) => {
      if (args[0] === pinTargetPath && args[1] === "r") {
        reachedTarget = true;
        await new Promise(resolve => setTimeout(resolve, Math.max(0, expiryAt - Date.now()) + 25));
      }
      return originalOpen(...args);
    };
    expiredDuringValidation = await consumeApproval(expiryRace.approvalId, pinBinding).then(() => false, error => /expired/.test(error.message));
  } finally { fs.open = originalOpen; }
  assert.equal(reachedTarget, true, "the fixture must cross expiry during actual file-pin verification");
  const expiryResolved = await readStateJson(path.join(home, "approvals", "resolved", expiryRace.approvalId + ".json"), 1_048_576);
  assert.deepEqual({ missingTimestampRejected, expiredDuringValidation, outcome: expiryResolved.outcome }, { missingTimestampRejected: true, expiredDuringValidation: true, outcome: "expired" });
  assert.equal(await fs.readFile(pinTargetPath, "utf8"), "v1");

  const oneListener = await createHookCommandApproval(createInput);
  const listener = await startApprovalConfirmationServer(oneListener.approvalId);
  try { await assert.rejects(() => startApprovalConfirmationServer(oneListener.approvalId), /already open/); }
  finally { listener.close(); }
  const reopened = await startApprovalConfirmationServer(oneListener.approvalId);
  reopened.close();
  await denyApproval(oneListener.approvalId);

  console.log("[approvals] bounded live confirmation listeners");
  const openListeners = [];
  let overflow;
  try {
    for (let i = 0; i < MAX_ACTIVE_APPROVAL_CONFIRMATIONS; i++) {
      const request = await createHookCommandApproval(createInput);
      openListeners.push(await startApprovalConfirmationServer(request.approvalId));
    }
    overflow = await createHookCommandApproval(createInput);
    await assert.rejects(() => startApprovalConfirmationServer(overflow.approvalId), /too many active local confirmation requests/);
    openListeners.pop().close();
    openListeners.push(await startApprovalConfirmationServer(overflow.approvalId));
  } finally {
    for (const openListener of openListeners) openListener.close();
  }

  console.log("[approvals] an approval survives process restart and consumes exactly once");
  const restart = await createHookCommandApproval(createInput);
  await pageApprove(restart.approvalId);
  const moduleHref = new URL("../dist/approvalOps.js", import.meta.url).href;
  const child = spawnSync(process.execPath, ["-e", `
    import(${JSON.stringify(moduleHref)}).then(async module => {
      const binding = ${JSON.stringify(binding)};
      const resolved = await module.consumeApproval(${JSON.stringify(restart.approvalId)}, binding);
      console.log("CONSUMED:" + resolved.outcome);
    }).catch(error => { console.error(String(error && error.message || error)); process.exit(1); });
  `], { cwd: base, env: { ...process.env, CODEXPRO_HOME: home }, encoding: "utf8", timeout: 60_000 });
  assert.equal(child.status, 0, `restart consumer failed: ${child.stderr || child.stdout}`);
  assert(child.stdout.includes("CONSUMED:approved"), `unexpected restart consumer output: ${child.stdout}`);
  await assert.rejects(() => consumeApproval(restart.approvalId, binding), /already approved/, "the record must stay consumed after the restart");

  console.log("approvals smoke passed");
} finally {
  if (previousHome === undefined) delete process.env.CODEXPRO_HOME;
  else process.env.CODEXPRO_HOME = previousHome;
}
