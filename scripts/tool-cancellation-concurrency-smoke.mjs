// Tool cancellation concurrency and ownership regression suite.
//
// Proves the edge cases around the server-owned AbortController map
// (toolAbortControllersByServer, keyed by the RAW JSON-RPC request id) and the
// transport-level notifications/cancelled interceptor (wireToolCancellation):
//   1a/1b id-kind distinction   numeric 5001 and string "5001" are DISTINCT
//                               owners; cancelling one must never abort the
//                               other (both directions, receipt-verified)
//   2      duplicate ownership  two raw-stdio tool calls sharing one request
//                               id: the FIRST-registered owner is the one
//                               aborted; the second completes normally; the
//                               non-owner's finally must not release the
//                               owner's registration (guarded delete).
//                               KNOWN RED against the current tree: this is
//                               the documented contract, and the current
//                               implementation cannot honor it (see the
//                               defect note in the failure detail — the SDK
//                               v2.4.0 always supplies extra.mcpReq.signal,
//                               so the server-owned fallback map never
//                               registers and the SDK's last-write-wins
//                               duplicate handling loses the first owner's
//                               cancel handle). Case 2b pins the containment
//                               invariants that hold regardless.
//   2b     duplicate containment truthful settlement for both same-id calls,
//                               B unaffected, distinct uncorrupted receipts,
//                               no cross-abort — must hold under ANY
//                               cancellation mechanism
//   3      stale completion     a cancellation arriving after the call settled
//                               is inert; the same id is immediately reusable
//   4a/4b startup race       a notifications/cancelled fired 0-50ms after the
//                               tool call must settle TRUTHFULLY (cancelled
//                               receipt or normal completion), never crash or
//                               hang; run on stdio and on HTTP
//   5      cleanup after error  a handler-internal error (read of a path
//                               outside the root throws after registration)
//                               releases ownership in finally: the same id is
//                               immediately re-registered and cancellable
//   6a/6b SSE disconnect is NOT cancellation (2025-11-25 era regression
//                               guard): aborting the session's GET SSE stream
//                               mid-flight leaves the tool running to a normal
//                               receipt, while a real notifications/cancelled
//                               POST on the same setup produces a cancelled
//                               receipt — the two paths stay distinguishable
// Case 7 (transport transparency of the interceptor) is owned by
// scripts/mcp-conformance-smoke.mjs (transport_context) and deliberately not
// duplicated here.
//
// Everything observable is server-side truth: durable bash operation receipts
// under <fixture>/operation ("terminationReason":"cancelled") plus the
// structured tool results (terminationReason, stdout markers). Bounded waits
// everywhere; no unbounded polls. Fixtures are fully isolated (CODEXPRO_HOME
// inside the fixture dir, CODEXPRO_* env stripped then re-pinned, synthetic
// credentials only — none exist), task-owned and removed on exit.
//
// The stdio fixture is a child of dist/stdio.js (the stdio entry that hosts
// dist/server.js, same as mcp-conformance-smoke.mjs); the HTTP fixture is a
// child of dist/http.js on an ephemeral loopback port.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import net from "node:net";
import path from "node:path";
import { once } from "node:events";
import { setTimeout as delay } from "node:timers/promises";
import { fixtureDir } from "./smoke-fixtures.mjs";

const REQUEST_TIMEOUT_MS = 15_000;
const RECEIPT_DEADLINE_MS = 10_000;
const POLL_INTERVAL_MS = 250;

const results = [];
const record = (caseName, ok, detail = "") => {
  results.push({ caseName, ok });
  console.log(`[cancel-concurrency] ${ok ? "PASS" : "FAIL"} ${caseName}${detail ? ` — ${detail}` : ""}`);
};
const runCase = async (caseName, fn) => {
  const started = Date.now();
  try {
    const detail = await fn();
    record(caseName, true, `${typeof detail === "string" ? detail : ""}(${Date.now() - started}ms)`.trim());
  } catch (error) {
    record(caseName, false, `${error && error.message} (${Date.now() - started}ms)`);
  }
};

const freePort = () => new Promise((resolve, reject) => {
  const s = net.createServer();
  s.on("error", reject);
  s.listen(0, "127.0.0.1", () => {
    const p = s.address().port;
    s.close((error) => (error ? reject(error) : resolve(p)));
  });
});

// Isolated fixture environment, same contract as mcp-conformance-smoke.mjs:
// strip every inherited CODEXPRO_*/CODEX_HOME variable, then pin the whole
// surface to the fixture root. No credentials are involved anywhere.
function baseEnv(root, extra = {}) {
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^CODEXPRO_|^CODEBASE_BRIDGE_|^CODEX_HOME$/i.test(k)));
  Object.assign(env, {
    CODEXPRO_HOME: `${root}/home`,
    CODEXPRO_ROOT: root,
    CODEXPRO_HOST: "127.0.0.1",
    CODEXPRO_ALLOW_NO_HTTP_TOKEN: "1",
    CODEXPRO_TOOL_MODE: "full",
    CODEXPRO_BASH_MODE: "full",
    CODEXPRO_WRITE_MODE: "workspace",
    CODEXPRO_TRACE_CANCEL: "1",
    CODEXPRO_CODEX_SESSIONS: "off",
    CODEX_HOME: `${root}/codex`,
    CODEXPRO_CODEX_DIR: `${root}/codex`,
    ...extra
  });
  for (const dir of ["OPERATION", "CHECKPOINT", "ACTIVITY", "TRUST", "JOB", "GOAL", "BATCH"]) env[`CODEXPRO_${dir}_DIR`] = `${root}/${dir.toLowerCase()}`;
  return env;
}

// ---- durable operation receipts (server-side truth) ----

function collectReceipts(operationDir, sinceMs) {
  const out = [];
  const walk = (dir, depth) => {
    if (depth > 6 || out.length > 5000) return;
    let entries;
    try { entries = fsSync.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      const p = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(p, depth + 1);
      else if (entry.isFile() && entry.name.endsWith(".json")) {
        let stat = null;
        try { stat = fsSync.statSync(p); } catch { continue; }
        if (stat.mtimeMs <= sinceMs) continue;
        let json = null;
        try { json = JSON.parse(fsSync.readFileSync(p, "utf8")); } catch { continue; }
        out.push({ file: p, json, mtimeMs: stat.mtimeMs });
      }
    }
  };
  walk(operationDir, 0);
  return out;
}
const bashReceiptsSince = (operationDir, sinceMs) => collectReceipts(operationDir, sinceMs).filter((r) => r.json?.kind === "bash");
// Null-safe: these are also called inside eager assert.ok message templates
// where the receipt legitimately may not exist (e.g. no normal receipt when
// the first owner was correctly cancelled).
const isCancelledReceipt = (r) => r?.json?.summary?.terminationReason === "cancelled";
const isNormalReceipt = (r) => r?.json?.summary?.terminationReason === "normal";
const receiptDuration = (r) => r?.json?.summary?.durationMs;

async function waitForReceipt(operationDir, sinceMs, predicate, deadlineMs = RECEIPT_DEADLINE_MS) {
  const deadline = Date.now() + deadlineMs;
  while (Date.now() < deadline) {
    const hit = bashReceiptsSince(operationDir, sinceMs).find(predicate);
    if (hit) return hit;
    await delay(POLL_INTERVAL_MS);
  }
  return null;
}

// ---- raw newline-delimited JSON-RPC client over the stdio fixture ----
// Ids are chosen by the CALLER (numeric and string ids must stay distinct),
// and duplicate ids are allowed so the ownership cases can drive raw-wire
// traffic the SDK client would never emit.

function createRawStdioClient(root) {
  const child = spawn(process.execPath, ["dist/stdio.js", "--root", root], {
    cwd: process.cwd(), env: baseEnv(root), stdio: ["pipe", "pipe", "pipe"], windowsHide: true
  });
  let buffer = "";
  const responses = new Map(); // exact id (numeric vs string distinct) -> [messages]
  const waiters = new Set();
  let stderrTail = "";
  const traceLines = [];
  child.stdout.on("data", (chunk) => {
    buffer += String(chunk);
    let index;
    while ((index = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, index).trim();
      buffer = buffer.slice(index + 1);
      if (!line) continue;
      let message;
      try { message = JSON.parse(line); } catch { continue; }
      if (message && message.id !== undefined && (message.result !== undefined || message.error !== undefined)) {
        const list = responses.get(message.id) ?? [];
        list.push(message);
        responses.set(message.id, list);
        for (const waiter of waiters) {
          if (waiter.id === message.id && (!waiter.predicate || waiter.predicate(message))) {
            waiters.delete(waiter);
            waiter.resolve(message);
            break;
          }
        }
      }
    }
  });
  child.stderr.on("data", (chunk) => {
    const text = String(chunk);
    stderrTail = (stderrTail + text).slice(-6000);
    for (const line of text.split(/\r?\n/)) if (line.includes("trace-cancel")) traceLines.push(line);
  });
  const send = (id, method, params) => {
    if (child.exitCode !== null || child.signalCode !== null) throw new Error(`stdio fixture exited early: ${stderrTail.slice(-400)}`);
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
  };
  const notify = (method, params) => {
    if (child.exitCode !== null || child.signalCode !== null) throw new Error(`stdio fixture exited early: ${stderrTail.slice(-400)}`);
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n");
  };
  const responsesFor = (id) => responses.get(id) ?? [];
  const waitForResponse = (id, { timeoutMs = REQUEST_TIMEOUT_MS, predicate } = {}) => {
    const hit = responsesFor(id).find(predicate ?? (() => true));
    if (hit) return Promise.resolve(hit);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        waiters.delete(waiter);
        reject(new Error(`timeout after ${timeoutMs}ms waiting for a response to id ${JSON.stringify(id)}${predicate ? " (filtered)" : ""}; stderr tail: ${stderrTail.slice(-400)}`));
      }, timeoutMs);
      const waiter = { id, predicate, resolve: (message) => { clearTimeout(timer); resolve(message); } };
      waiters.add(waiter);
    });
  };
  const alive = () => child.exitCode === null && child.signalCode === null;
  const close = async () => {
    try { child.stdin.end(); } catch { /* already gone */ }
    const outcome = await Promise.race([once(child, "exit"), delay(8000).then(() => null)]);
    if (!outcome && child.exitCode === null && child.signalCode === null) {
      child.kill("SIGKILL");
      await Promise.race([once(child, "exit"), delay(2000).then(() => null)]);
    }
    return outcome;
  };
  return { child, send, notify, responsesFor, waitForResponse, alive, close, stderr: () => stderrTail, traceLines };
}

// ---- raw Streamable HTTP client (POST + GET SSE, explicit ids) ----

const parseBody = (text) => {
  if (text.startsWith("event:") || text.includes("\nevent:") || (text.includes("data:") && !text.trimStart().startsWith("{"))) {
    const data = text.split(/\r?\n/).filter((line) => line.startsWith("data: ")).at(-1);
    return data ? JSON.parse(data.slice(6)) : null;
  }
  return text ? JSON.parse(text) : null;
};

const httpPost = async (base, payload, sessionId, timeoutMs = REQUEST_TIMEOUT_MS) => {
  const headers = { "Content-Type": "application/json", Accept: "application/json, text/event-stream" };
  if (sessionId) headers["Mcp-Session-Id"] = sessionId;
  const response = await fetch(`${base}/mcp`, { method: "POST", headers, body: JSON.stringify(payload), signal: AbortSignal.timeout(timeoutMs) });
  const text = await response.text();
  return { status: response.status, body: parseBody(text), raw: text, sessionHeader: response.headers.get("mcp-session-id") };
};

const openSseGet = async (base, sessionId) => {
  const controller = new AbortController();
  const response = await fetch(`${base}/mcp`, {
    headers: { Accept: "text/event-stream", "Mcp-Session-Id": sessionId },
    signal: controller.signal
  });
  return { response, controller };
};

const main = async () => {
  const root = await fixtureDir("codexpro-tool-cancellation-");
  await fs.mkdir(path.join(root, "workspace"), { recursive: true });
  const operationDir = path.join(root, "operation");

  // ---- stdio fixture: fallback map + notifications/cancelled path ----
  const stdio = createRawStdioClient(root);
  let healthId = 90_000;
  const healthCheck = async (label) => {
    const id = ++healthId;
    stdio.send(id, "tools/list", {});
    const response = await stdio.waitForResponse(id, { timeoutMs: 10_000 });
    assert.ok(response.result && Array.isArray(response.result.tools) && response.result.tools.length >= 20,
      `${label}: the server must stay healthy (tools/list), got ${JSON.stringify(response).slice(0, 200)}`);
  };

  try {
    stdio.send(1, "initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "codexpro-cancel-concurrency", version: "0.0.0" } });
    const init = await stdio.waitForResponse(1, { timeoutMs: REQUEST_TIMEOUT_MS });
    assert.ok(init.result, `stdio initialize must succeed: ${JSON.stringify(init).slice(0, 200)}`);
    stdio.notify("notifications/initialized", {});
    await healthCheck("stdio setup");

    // ---- Case 1a: cancel the NUMERIC id; the string-id twin must survive ----
    await runCase("1a numeric-id cancelled, string-id twin unaffected", async () => {
      const caseStart = Date.now();
      stdio.send(5001, "tools/call", { name: "bash", arguments: { command: "echo R1-NUMERIC-MARKER && sleep 10", timeout_ms: 30000 } });
      await delay(150);
      stdio.send("5001", "tools/call", { name: "bash", arguments: { command: "echo R1-STRING-MARKER && sleep 4", timeout_ms: 30000 } });
      await delay(650); // ~800ms after the numeric call started
      stdio.notify("notifications/cancelled", { requestId: 5001, reason: "cancel-concurrency 1a numeric only" });
      const cancelled = await waitForReceipt(operationDir, caseStart, isCancelledReceipt);
      assert.ok(cancelled, "cancelling ONLY numeric id 5001 must abort its bash child within 10s (no cancelled receipt appeared)");
      // The 300ms floor distinguishes a mid-flight kill from the startup-race
      // shape (case 4a: +0..50ms registrations settle almost instantly). The
      // case-design cancel lands ~800ms into the call, but under chain load
      // the client-side timer drifts late while the server registers the call
      // late too, so the observed duration compresses (measured 452ms on a
      // loaded macos-15-intel runner — still unambiguously mid-flight).
      assert.ok(receiptDuration(cancelled) >= 300 && receiptDuration(cancelled) < 9000,
      `the cancelled receipt must be the sleep-10 numeric call killed mid-flight (well before a full 10s run; the JS timer that fires the cancel drifts under chain load), got durationMs=${receiptDuration(cancelled)}`);
      const stringResponse = await stdio.waitForResponse("5001", { timeoutMs: 12_000, predicate: (m) => m.result !== undefined || m.error !== undefined });
      assert.ok(stringResponse.result, `the string-id call must complete normally, got ${JSON.stringify(stringResponse).slice(0, 200)}`);
      const structured = JSON.stringify(stringResponse.result);
      assert.ok(structured.includes("R1-STRING-MARKER"), "the string-id response must carry its own stdout marker");
      assert.ok(structured.includes('"terminationReason":"normal"'), "the string-id response must report terminationReason normal");
      assert.ok(!structured.includes('"terminationReason":"cancelled"'), "the string-id response must NOT be cancelled");
      await delay(300); // let any numeric response and receipt writes land
      const cancelledAll = bashReceiptsSince(operationDir, caseStart).filter(isCancelledReceipt);
      assert.equal(cancelledAll.length, 1, `exactly one bash call may be cancelled this round, got ${cancelledAll.length}`);
      const normalAll = bashReceiptsSince(operationDir, caseStart).filter(isNormalReceipt);
      assert.ok(normalAll.some((r) => (receiptDuration(r) ?? 0) >= 3500), "the string-id sleep 4 must appear as a full-run normal receipt");
      for (const message of stdio.responsesFor(5001)) {
        assert.ok(!JSON.stringify(message).includes('"terminationReason":"normal"'), "the numeric-id call must never complete normally");
      }
      await healthCheck("1a after");
      return `cancelled receipt ${path.basename(cancelled.file)} durationMs=${receiptDuration(cancelled)}; string-id call normal`;
    });

    // ---- Case 1b: cancel the STRING id; the numeric-id twin must survive ----
    await runCase("1b string-id cancelled, numeric-id twin unaffected", async () => {
      const caseStart = Date.now();
      stdio.send(5002, "tools/call", { name: "bash", arguments: { command: "echo R2-NUMERIC-MARKER && sleep 4", timeout_ms: 30000 } });
      await delay(150);
      stdio.send("5002", "tools/call", { name: "bash", arguments: { command: "echo R2-STRING-MARKER && sleep 10", timeout_ms: 30000 } });
      await delay(650);
      stdio.notify("notifications/cancelled", { requestId: "5002", reason: "cancel-concurrency 1b string only" });
      const cancelled = await waitForReceipt(operationDir, caseStart, isCancelledReceipt);
      assert.ok(cancelled, "cancelling ONLY string id \"5002\" must abort its bash child within 10s");
      assert.ok(receiptDuration(cancelled) >= 500 && receiptDuration(cancelled) < 9000,
        `the cancelled receipt must be the sleep-10 string call killed mid-flight (well before a full 10s run), got durationMs=${receiptDuration(cancelled)}`);
      const numericResponse = await stdio.waitForResponse(5002, { timeoutMs: 12_000, predicate: (m) => m.result !== undefined || m.error !== undefined });
      assert.ok(numericResponse.result, `the numeric-id call must complete normally, got ${JSON.stringify(numericResponse).slice(0, 200)}`);
      const structured = JSON.stringify(numericResponse.result);
      assert.ok(structured.includes("R2-NUMERIC-MARKER"), "the numeric-id response must carry its own stdout marker");
      assert.ok(structured.includes('"terminationReason":"normal"'), "the numeric-id response must report terminationReason normal");
      assert.ok(!structured.includes('"terminationReason":"cancelled"'), "the numeric-id response must NOT be cancelled");
      await delay(300);
      const cancelledAll = bashReceiptsSince(operationDir, caseStart).filter(isCancelledReceipt);
      assert.equal(cancelledAll.length, 1, `exactly one bash call may be cancelled this round, got ${cancelledAll.length}`);
      const normalAll = bashReceiptsSince(operationDir, caseStart).filter(isNormalReceipt);
      assert.ok(normalAll.some((r) => (receiptDuration(r) ?? 0) >= 3500), "the numeric-id sleep 4 must appear as a full-run normal receipt");
      for (const message of stdio.responsesFor("5002")) {
        assert.ok(!JSON.stringify(message).includes('"terminationReason":"normal"'), "the string-id call must never complete normally");
      }
      await healthCheck("1b after");
      return `cancelled receipt ${path.basename(cancelled.file)} durationMs=${receiptDuration(cancelled)}; numeric-id call normal`;
    });

    // ---- Cases 2 + 2b: duplicate raw-wire request id, one round, two lenses ----
    // A registers id 7000 first (the wrapped handler's synchronous prelude
    // registers strictly before the next stdin line is dispatched), B arrives
    // with the SAME id and must not take or drop it. One round drives both
    // lenses:
    //   case 2  the DOCUMENTED ownership contract: the cancellation must abort
    //           the first-registered owner (A). KNOWN RED — see the defect
    //           note in the failure detail; the coordinator owns src changes.
    //   case 2b containment invariants that must hold REGARDLESS of which
    //           mechanism serves cancellation: truthful settlement for both
    //           calls, B unaffected, receipts distinct and uncorrupted.
    const duplicateRound = { settled: false, bResponse: null, bReceipt: null, aCancelledReceipt: null, aNormalReceipt: null, cancelledCount: 0, error: null };
    try {
      const caseStart = Date.now();
      duplicateRound.caseStart = caseStart;
      stdio.send(7000, "tools/call", { name: "bash", arguments: { command: "echo DUP-OWNER-A && sleep 12", timeout_ms: 30000 } });
      await delay(400);
      stdio.send(7000, "tools/call", { name: "bash", arguments: { command: "echo DUP-OWNER-B && sleep 0.2", timeout_ms: 30000 } });
      duplicateRound.bResponse = await stdio.waitForResponse(7000, { timeoutMs: 10_000, predicate: (m) => JSON.stringify(m).includes("DUP-OWNER-B") });
      await delay(300); // B settled; its finally ran — A's registration must survive it
      stdio.notify("notifications/cancelled", { requestId: 7000, reason: "cancel-concurrency 2 duplicate" });
      const deadline = Date.now() + 17_000; // A must settle: killed mid-flight OR its full sleep 12
      while (Date.now() < deadline && !duplicateRound.aCancelledReceipt && !duplicateRound.aNormalReceipt) {
        const fresh = bashReceiptsSince(operationDir, caseStart);
        duplicateRound.aCancelledReceipt = fresh.find(isCancelledReceipt) ?? null;
        duplicateRound.aNormalReceipt = fresh.find((r) => isNormalReceipt(r) && (receiptDuration(r) ?? 0) >= 11_000) ?? null;
        if (!duplicateRound.aCancelledReceipt && !duplicateRound.aNormalReceipt) await delay(POLL_INTERVAL_MS);
      }
      const fresh = bashReceiptsSince(operationDir, caseStart);
      duplicateRound.cancelledCount = fresh.filter(isCancelledReceipt).length;
      // B's "short" wall duration includes process-spawn latency, which
      // sustained gate load can push past a tight bound (observed: a 200ms
      // sleep exceeding 1500ms under release-gate load). 2500ms still sits
      // far below A's 11s full-run floor, so the distinction it guards holds.
      duplicateRound.bReceipt = fresh.find((r) => isNormalReceipt(r) && (receiptDuration(r) ?? 9_999) < 2500) ?? null;
      duplicateRound.settled = Boolean(duplicateRound.aCancelledReceipt || duplicateRound.aNormalReceipt);
    } catch (error) {
      duplicateRound.error = error;
    }

    await runCase("2 duplicate id: first-registered owner aborted (documented contract)", async () => {
      assert.ok(!duplicateRound.error, `the duplicate-id round must complete: ${duplicateRound.error?.message ?? ""}`);
      assert.ok(duplicateRound.settled, "A must settle within 17s of the cancellation (killed mid-flight or full run) — a hang means no cancellation path engaged at all");
      assert.ok(duplicateRound.aCancelledReceipt,
        "DEFECT (lost ownership): the cancellation aborted NOTHING — the first-registered owner (A) ran to full completion. " +
        `Observed: A's normal receipt durationMs=${receiptDuration(duplicateRound.aNormalReceipt)}; zero cancelled receipts this round (${duplicateRound.cancelledCount}). ` +
        "Cause chain (verified): SDK v2.4.0 always delivers extra.mcpReq.signal, so the server-owned fallback map (toolAbortControllersByServer) never registers and " +
        "wireToolCancellation aborts an empty map; the SDK's internal per-request map is last-write-wins, so the duplicate id clobbered A's cancel handle and B's guarded " +
        "delete removed it. The documented never-replace ownership rule is therefore inert on every transport.");
      const aDuration = receiptDuration(duplicateRound.aCancelledReceipt) ?? -1;
      assert.ok(aDuration >= 500 && aDuration < 10_000, `the cancelled receipt must be A (killed mid-flight of its sleep 12; a full run is >= 11s and is asserted separately), got durationMs=${aDuration}`);
      const corruptA = stdio.responsesFor(7000).find((m) => JSON.stringify(m).includes("DUP-OWNER-A") && JSON.stringify(m).includes('"terminationReason":"normal"'));
      assert.ok(!corruptA, "A must never report a normal completion under the documented contract");
      return `A cancelled (durationMs=${aDuration}, ${path.basename(duplicateRound.aCancelledReceipt.file)})`;
    });

    await runCase("2b duplicate id containment: truthful settlement, B unaffected, receipts uncorrupted", async () => {
      assert.ok(!duplicateRound.error, `the duplicate-id round must complete: ${duplicateRound.error?.message ?? ""}`);
      assert.ok(duplicateRound.bResponse?.result, `the second same-id call (B) must answer normally, got ${JSON.stringify(duplicateRound.bResponse).slice(0, 200)}`);
      const bText = JSON.stringify(duplicateRound.bResponse);
      assert.ok(bText.includes("DUP-OWNER-B"), "B's response must carry its own stdout marker");
      assert.ok(bText.includes('"terminationReason":"normal"') && !bText.includes('"terminationReason":"cancelled"'), "B must complete normally, untouched by A's cancellation");
      assert.ok(duplicateRound.settled, "A must settle truthfully within 17s (cancelled receipt or full-run normal receipt) — no silent hang");
      if (duplicateRound.aNormalReceipt) {
        assert.ok((receiptDuration(duplicateRound.aNormalReceipt) ?? 0) >= 11_000, "a full-run A receipt must cover its whole sleep 12 (truthful completion, no partial state)");
      } else {
        assert.ok((receiptDuration(duplicateRound.aCancelledReceipt) ?? 9_999) < 10_000, "a cancelled A receipt must show a mid-flight kill (a full sleep-12 run is >= 11s)");
      }
      assert.ok(duplicateRound.bReceipt, "B must leave its own normal short receipt (bound 2500ms; a normal receipt above it means spawn latency exceeded the short-call margin under load — check the receipt durations in the operation dir)");
      const aReceiptFile = duplicateRound.aCancelledReceipt?.file ?? duplicateRound.aNormalReceipt?.file;
      assert.ok(aReceiptFile, "A must leave exactly one settlement receipt");
      assert.notEqual(aReceiptFile, duplicateRound.bReceipt.file, "A's and B's receipts must be distinct files — neither corrupts the other's receipt");
      assert.ok(duplicateRound.cancelledCount <= 1, `at most one bash call may be cancelled this round (no cross-abort), got ${duplicateRound.cancelledCount}`);
      assert.ok(stdio.alive(), "the stdio server must stay alive across duplicate-id ownership traffic");
      await healthCheck("2b after");
      return `A ${duplicateRound.aCancelledReceipt ? "cancelled" : "ran to full completion"}; B normal (${path.basename(duplicateRound.bReceipt.file)}, durationMs=${receiptDuration(duplicateRound.bReceipt)}); receipts distinct`;
    });

    // ---- Case 3: stale completion — cancellation of a settled id is inert ----
    await runCase("3 stale cancellation inert, id reusable", async () => {
      const caseStart = Date.now();
      stdio.send(8100, "tools/call", { name: "bash", arguments: { command: "echo STALE-FIRST-MARKER", timeout_ms: 15000 } });
      const first = await stdio.waitForResponse(8100, { timeoutMs: 12_000, predicate: (m) => m.result !== undefined || m.error !== undefined });
      assert.ok(first.result, `the first call must settle normally, got ${JSON.stringify(first).slice(0, 200)}`);
      stdio.notify("notifications/cancelled", { requestId: 8100, reason: "cancel-concurrency 3 stale (already settled)" });
      await delay(300);
      stdio.send(8100, "tools/call", { name: "bash", arguments: { command: "echo STALE-REUSE-MARKER && sleep 2", timeout_ms: 20000 } });
      const second = await stdio.waitForResponse(8100, { timeoutMs: 15_000, predicate: (m) => m !== first && (m.result !== undefined || m.error !== undefined) });
      assert.ok(second.result, `the reused-id call must settle normally, got ${JSON.stringify(second).slice(0, 200)}`);
      const structured = JSON.stringify(second.result);
      assert.ok(structured.includes("STALE-REUSE-MARKER"), "the reused-id response must carry its own marker");
      assert.ok(structured.includes('"terminationReason":"normal"'), "the reused-id call must run to a normal termination");
      assert.ok(stdio.alive(), "the stdio server must stay alive across stale cancellation traffic");
      const stray = bashReceiptsSince(operationDir, caseStart).filter(isCancelledReceipt);
      assert.equal(stray.length, 0, `a stale cancellation must cancel nothing, got ${stray.length} cancelled receipts`);
      await healthCheck("3 after");
      return "stale notification accepted silently; same id immediately reused with a normal completion";
    });

    // ---- Case 4a: cancellation during startup (stdio, sequential for exact receipt attribution) ----
    await runCase("4a startup race on stdio settles truthfully (no crash, no hang)", async () => {
      const delays = [0, 10, 30, 50];
      const outcomes = [];
      for (let i = 0; i < delays.length; i++) {
        assert.ok(stdio.alive(), `iteration ${i}: stdio server died before the race`);
        const iterStart = Date.now();
        const id = 8200 + i;
        stdio.send(id, "tools/call", { name: "bash", arguments: { command: `echo RACE-${i}-MARKER && sleep 3`, timeout_ms: 20000 } });
        if (delays[i] > 0) await delay(delays[i]);
        stdio.notify("notifications/cancelled", { requestId: id, reason: `cancel-concurrency 4a race ${delays[i]}ms` });
        const deadline = Date.now() + 12_000;
        let outcome = null;
        while (Date.now() < deadline && !outcome) {
          const response = stdio.responsesFor(id)[0];
          const cancelled = bashReceiptsSince(operationDir, iterStart).find(isCancelledReceipt);
          const normal = bashReceiptsSince(operationDir, iterStart).find((r) => isNormalReceipt(r) && (receiptDuration(r) ?? 0) >= 2800);
          if (cancelled) outcome = { kind: "cancelled receipt", durationMs: receiptDuration(cancelled) };
          else if (normal) outcome = { kind: "normal completion", durationMs: receiptDuration(normal) };
          else if (response) {
            const text = JSON.stringify(response);
            assert.ok(text.includes('"terminationReason":"normal"') || text.includes('"terminationReason":"cancelled"'),
              `race iteration ${i}: response must be truthful (normal or cancelled), got ${text.slice(0, 200)}`);
            outcome = { kind: "response (normal)", durationMs: null };
          } else await delay(POLL_INTERVAL_MS);
        }
        assert.ok(outcome, `race iteration ${i} (cancel at +${delays[i]}ms) never settled within 12s — hang suspected`);
        assert.ok(stdio.alive(), `race iteration ${i}: stdio server crashed`);
        outcomes.push(`+${delays[i]}ms=${outcome.kind}`);
      }
      await healthCheck("4a after");
      return outcomes.join(", ");
    });

    // ---- Case 5: a handler-internal error releases ownership in finally ----
    await runCase("5 same id reusable-and-cancellable after a handler error", async () => {
      const caseStart = Date.now();
      // Schema-valid string path that the guard throws on INSIDE the wrapped
      // handler (after registration): a read escaping the workspace root.
      stdio.send(8300, "tools/call", { name: "read", arguments: { path: "../outside-root-cancel-probe.txt" } });
      const errorResponse = await stdio.waitForResponse(8300, { timeoutMs: 12_000, predicate: (m) => m.result !== undefined || m.error !== undefined });
      const errorText = JSON.stringify(errorResponse);
      const errored = errorResponse.error !== undefined || errorResponse.result?.isError === true || errorText.includes('"error"');
      assert.ok(errored, `the outside-root read must settle as an error, got ${errorText.slice(0, 240)}`);
      await delay(200);
      // The very same id must be re-registerable: cancel must now work.
      stdio.send(8300, "tools/call", { name: "bash", arguments: { command: "echo AFTER-ERROR-CANCEL && sleep 6", timeout_ms: 30000 } });
      await delay(600);
      stdio.notify("notifications/cancelled", { requestId: 8300, reason: "cancel-concurrency 5 after error" });
      const cancelled = await waitForReceipt(operationDir, caseStart, (r) => isCancelledReceipt(r) && (receiptDuration(r) ?? 9_999) < 8000);
      assert.ok(cancelled, "the post-error same-id call must be cancellable within 10s — a leaked registration from the erroring handler would prevent this");
      const ranToCompletion = bashReceiptsSince(operationDir, caseStart).filter((r) => isNormalReceipt(r) && (receiptDuration(r) ?? 0) >= 5000);
      assert.equal(ranToCompletion.length, 0, "the sleep-6 call must not have run to completion");
      await healthCheck("5 after");
      return `error settled (isError/error envelope); reused id 8300 cancelled with durationMs=${receiptDuration(cancelled)}`;
    });

    const stdioExit = await stdio.close();
    assert.ok(stdioExit, "the stdio fixture must retire when stdin closes");
    record("stdio fixture lifecycle", true, `exit ${stdioExit[0] ?? stdioExit[1]} after stdin close`);

    // ---- HTTP fixture: SDK per-request signal path + GET SSE ----
    const port = await freePort();
    const httpChild = spawn(process.execPath, ["dist/http.js"], {
      cwd: process.cwd(), env: baseEnv(root, { CODEXPRO_PORT: String(port) }), stdio: ["ignore", "pipe", "pipe"], windowsHide: true
    });
    let httpStderr = "";
    httpChild.stderr.on("data", (c) => { httpStderr = (httpStderr + String(c)).slice(-6000); });
    const httpExit = once(httpChild, "exit");
    const base = `http://127.0.0.1:${port}`;
    const httpSessions = []; // declared outside the try: the finally must see it
    try {
      let announced = false;
      for (let i = 0; i < 150 && !announced; i++) {
        announced = /HTTP MCP listening on /.test(httpStderr);
        if (!announced) await delay(100);
      }
      assert.ok(announced, `the HTTP fixture must start and announce its listener: ${httpStderr.slice(-300)}`);

      const initializeSession = async () => {
        const init = await httpPost(base, { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "codexpro-cancel-concurrency", version: "0.0.0" } } });
        assert.equal(init.status, 200, `HTTP initialize must succeed: ${init.raw.slice(0, 200)}`);
        assert.ok(init.body?.result, "HTTP initialize must return a result");
        const session = init.sessionHeader;
        assert.ok(session, "Streamable HTTP must mint a session id");
        httpSessions.push(session);
        const ack = await httpPost(base, { jsonrpc: "2.0", method: "notifications/initialized" }, session);
        assert.ok([200, 202].includes(ack.status), `notifications/initialized must be accepted, got ${ack.status}`);
        return session;
      };

      // ---- Case 4b: cancellation during startup over HTTP (genuine reorder window) ----
      await runCase("4b startup race on HTTP settles truthfully (no crash, no hang)", async () => {
        const session = await initializeSession();
        const delays = [0, 10, 30, 50];
        const outcomes = [];
        for (let i = 0; i < delays.length; i++) {
          const iterStart = Date.now();
          const id = 9210 + i;
          const callPromise = httpPost(base, { jsonrpc: "2.0", id, method: "tools/call", params: { name: "bash", arguments: { command: `echo HTTPRACE-${i}-MARKER && sleep 3`, timeout_ms: 20000 } } }, session, 20_000).catch(() => null);
          if (delays[i] > 0) await delay(delays[i]);
          const cancelPost = await httpPost(base, { jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: id, reason: `cancel-concurrency 4b race ${delays[i]}ms` } }, session);
          assert.ok([200, 202].includes(cancelPost.status), `the cancellation POST must be accepted, got ${cancelPost.status}`);
          const deadline = Date.now() + 12_000;
          let outcome = null;
          while (Date.now() < deadline && !outcome) {
            const cancelled = bashReceiptsSince(operationDir, iterStart).find(isCancelledReceipt);
            const normal = bashReceiptsSince(operationDir, iterStart).find((r) => isNormalReceipt(r) && (receiptDuration(r) ?? 0) >= 2800);
            if (cancelled) outcome = { kind: "cancelled receipt", durationMs: receiptDuration(cancelled) };
            else if (normal) outcome = { kind: "normal completion", durationMs: receiptDuration(normal) };
            else await delay(POLL_INTERVAL_MS);
          }
          callPromise.catch(() => { /* cancelled calls may never answer over HTTP */ });
          assert.ok(outcome, `HTTP race iteration ${i} (cancel at +${delays[i]}ms) never settled within 12s — hang suspected`);
          assert.ok(!/exit code|exited/i.test(httpStderr.slice(-200)) && httpChild.exitCode === null, `HTTP race iteration ${i}: HTTP fixture crashed`);
          outcomes.push(`+${delays[i]}ms=${outcome.kind}`);
          await delay(150); // receipt writes settle before the next freshness window opens
        }
        const healthy = await httpPost(base, { jsonrpc: "2.0", id: 9299, method: "tools/list", params: {} }, session);
        assert.equal(healthy.status, 200, "the HTTP fixture must stay healthy after the race");
        return outcomes.join(", ");
      });

      // ---- Case 6a: aborting the GET SSE stream is NOT cancellation ----
      await runCase("6a SSE disconnect mid-flight does NOT cancel the running tool", async () => {
        const caseStart = Date.now();
        const session = await initializeSession();
        const sse = await openSseGet(base, session);
        try {
          assert.equal(sse.response.status, 200, `the session GET SSE stream must open, got ${sse.response.status}`);
          const callPromise = httpPost(base, { jsonrpc: "2.0", id: 9300, method: "tools/call", params: { name: "bash", arguments: { command: "echo SSE-DISCONNECT-PROBE && sleep 4", timeout_ms: 30000 } } }, session, 25_000);
          await delay(1200); // the tool is now mid-flight
          sse.controller.abort(new Error("fixture UI disconnect"));
          const call = await callPromise;
          assert.equal(call.status, 200, `the tool call must survive the SSE disconnect and answer normally, got ${call.status}: ${call.raw.slice(0, 200)}`);
          const structured = JSON.stringify(call.body ?? {});
          assert.ok(structured.includes("SSE-DISCONNECT-PROBE"), "the surviving call must carry its stdout marker");
          assert.ok(structured.includes('"terminationReason":"normal"'), "the surviving call must report terminationReason normal");
          const normalReceipt = await waitForReceipt(operationDir, caseStart, (r) => isNormalReceipt(r) && (receiptDuration(r) ?? 0) >= 3500);
          assert.ok(normalReceipt, "a full-run normal receipt must be recorded for the sleep-4 call");
          const cancelledAny = bashReceiptsSince(operationDir, caseStart).filter(isCancelledReceipt);
          assert.equal(cancelledAny.length, 0, `an SSE disconnect must not cancel anything, got ${cancelledAny.length} cancelled receipts`);
          return "GET SSE aborted at ~1.2s; the sleep-4 call completed normally with a normal receipt";
        } finally {
          if (!sse.controller.signal.aborted) sse.controller.abort(new Error("fixture cleanup"));
        }
      });

      // ---- Case 6b: a REAL notifications/cancelled POST on the same setup cancels ----
      await runCase("6b real notifications/cancelled on the SSE setup cancels the tool", async () => {
        const caseStart = Date.now();
        const session = await initializeSession();
        const sse = await openSseGet(base, session);
        try {
          assert.equal(sse.response.status, 200, `the session GET SSE stream must open, got ${sse.response.status}`);
          // A cancelled request's response is dropped by the SDK, so this POST
          // is bounded at 8s: long enough for a defect-mode full sleep-6 run
          // (which must be caught), short enough to not stall the suite.
          const callPromise = httpPost(base, { jsonrpc: "2.0", id: 9301, method: "tools/call", params: { name: "bash", arguments: { command: "echo SSE-REAL-CANCEL-PROBE && sleep 6", timeout_ms: 30000 } } }, session, 8_000).catch(() => null);
          await delay(1000); // the tool is now mid-flight
          const cancelPost = await httpPost(base, { jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 9301, reason: "cancel-concurrency 6b real cancellation" } }, session);
          assert.ok([200, 202].includes(cancelPost.status), `the real cancellation POST must be accepted, got ${cancelPost.status}`);
          const cancelled = await waitForReceipt(operationDir, caseStart, (r) => isCancelledReceipt(r) && (receiptDuration(r) ?? 9_999) < 6000);
          assert.ok(cancelled, "a real notifications/cancelled must abort the running tool within 10s (cancelled receipt; the kill delivery drifts under chain load)");
          const ranToCompletion = bashReceiptsSince(operationDir, caseStart).filter((r) => isNormalReceipt(r) && (receiptDuration(r) ?? 0) >= 5000);
          assert.equal(ranToCompletion.length, 0, "the sleep-6 call must not run to completion after the real cancellation");
          const response = await callPromise;
          if (response) assert.ok(!JSON.stringify(response.body ?? {}).includes('"terminationReason":"normal"'), "the cancelled call must never report a normal completion");
          return `cancelled receipt ${path.basename(cancelled.file)} durationMs=${receiptDuration(cancelled)} — distinguishable from the 6a disconnect path`;
        } finally {
          if (!sse.controller.signal.aborted) sse.controller.abort(new Error("fixture cleanup"));
        }
      });
    } finally {
      for (const session of httpSessions) {
        await fetch(`${base}/mcp`, { method: "DELETE", headers: { "Mcp-Session-Id": session }, signal: AbortSignal.timeout(5000) }).catch(() => {});
      }
      httpChild.kill("SIGTERM");
      const outcome = await Promise.race([httpExit, delay(8000).then(() => null)]);
      if (!outcome && httpChild.exitCode === null && httpChild.signalCode === null) {
        httpChild.kill("SIGKILL");
        await Promise.race([httpExit, delay(2000).then(() => null)]);
      }
      record("http fixture lifecycle", Boolean(outcome), outcome ? `exit ${outcome[0] ?? outcome[1]} after SIGTERM` : "SIGKILL fallback");
    }
  } finally {
    if (stdio.alive()) await stdio.close();
  }

  const passed = results.filter((r) => r.ok).length;
  console.log(`[cancel-concurrency] summary: ${passed}/${results.length} cases passed`);
  if (passed !== results.length) {
    for (const failure of results.filter((r) => !r.ok)) console.error(`[cancel-concurrency] FAILED: ${failure.caseName}`);
    if (stdio.traceLines.length) console.error(`[cancel-concurrency] trace-cancel evidence (stdio interceptor saw ${stdio.traceLines.length} cancellation notifications):\n  ${stdio.traceLines.slice(-6).join("\n  ")}`);
    process.exitCode = 1;
    return;
  }
  console.log("tool cancellation concurrency smoke passed");
};

// Hard watchdog: every wait in this suite is bounded; 300s means something is
// structurally wrong. process.exit still runs the fixture cleanup hook.
const watchdog = setTimeout(() => {
  console.error("[cancel-concurrency] FATAL: suite exceeded its 300s watchdog; aborting (fixtures still cleaned up on exit)");
  process.exit(1);
}, 300_000);
watchdog.unref();

main().then(() => {
  console.log("tool cancellation concurrency smoke finished");
}).catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
