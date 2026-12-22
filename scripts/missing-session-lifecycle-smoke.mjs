// Missing-session lifecycle evidence suite.
//
// Live observation (installed 0.38.2 runtime): connection diagnostics showed
// 74 missing_session failures among 422 arrivals on a healthy deployment.
// Arrivals that carry a well-formed Mcp-Session-Id this runtime does not hold
// are the undiagnosed bucket: ids stale after a runtime restart, TTL expiry,
// capacity eviction, request-ID history exhaustion or DELETE, plus
// never-seen/forged ids. This suite drives every client lifecycle that
// produces such an arrival against task-owned fixture HTTP servers and
// asserts, per flow, the client envelope AND the additive sanitized counters
//   event:missing_session_detail:<METHOD>:<retirement-reason|never_seen>
// surfaced as missing_session_details / missing_session_kinds next to the
// sessionless fields. Session-id values, tokens and payload contents are
// never recorded or printed; only sanitized aggregates and envelopes appear.
//   F1 stale-id POST after TTL expiry -> 404 "Session not found" envelope and
//      POST:session_expired; the genuine http_failure_reasons counters keep
//      counting exactly as before (no suppression, no reclassification).
//   F2 stale-id POST after request-ID history exhaustion (bounded ping
//      batches drive the 4096-ID ceiling) -> POST:session_history_exhausted
//      and the history-exhausted envelope.
//   F3 stale-id POST after capacity eviction -> POST:session_evicted.
//   F4 forged but well-formed ids -> POST:never_seen; exactly three of them
//      flip the verdict to degraded (never-seen traffic stays suspect).
//   F5 stale-id GET and stale-id DELETE -> the same known-removed split by
//      method (GET:session_evicted / DELETE:session_evicted).
//   F6 fresh reconnect that re-initializes -> zero failure-counter movement.
//   F7 restart-stale simulation: a real session id from instance one replayed
//      against a freshly started instance with a fresh store -> never_seen,
//      documenting the restart case the live sample exhibits.
// Verdict refinement (both directions): the known-removed churn of
// F1/F2/F3/F5 must leave connection.state healthy while the never-seen
// traffic of F4 must degrade it, so the refinement neither over-suppresses
// nor keeps false degradation. Resource hygiene: transports drain back to the
// baseline after TTL pruning, removedSessions stays bounded (an id removed
// long enough ago reclassifies as never_seen because the removal memory is
// itself TTL-pruned), and the telemetry counter/event stores stay within
// their caps. The TTL config clamps to a 60000 ms floor (loadConfig bounds),
// so expiry uses the same bounded wait pattern as
// http-session-lifecycle-smoke --expiry. Synthetic random credential only;
// it is never printed.
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import net from "node:net";
import { spawn } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { setTimeout as delay } from "node:timers/promises";
import { fixtureDir } from "./smoke-fixtures.mjs";

const root = await fixtureDir("codexpro-missing-session-lifecycle-");
const entry = path.resolve(process.argv[2] || "dist/http.js");
// loadConfig clamps CODEXPRO_HTTP_SESSION_TTL_MS to a 60000 ms floor, so the
// suite pins the floor explicitly and waits deterministically past it.
const TTL_MS = 60000;
const REQUEST_ID_HISTORY_CEILING = 4096;
const BATCH_SIZE = 64;
const BATCH_LOOP_BOUND = 80;

const freePort = () => new Promise((resolve, reject) => {
  const s = net.createServer();
  s.on("error", reject);
  s.listen(0, "127.0.0.1", () => {
    const p = s.address().port;
    s.close((error) => (error ? reject(error) : resolve(p)));
  });
});

const children = [];
const stderrs = {};

const waitFor = async (probe, opts = {}) => {
  const tries = opts.tries ?? 60;
  const pauseMs = opts.pauseMs ?? 100;
  let value = await probe();
  for (let i = 0; i < tries && !value; i++) {
    await delay(pauseMs);
    value = await probe();
  }
  return value;
};

const STALE_ENVELOPE = { jsonrpc: "2.0", error: { code: -32001, message: "Session not found" }, id: null };
let requestSequence = 0;

function makeDriver(url, credential) {
  const authHeaders = { Authorization: `Bearer ${credential}` };
  const parseMessages = (text) => {
    const trimmed = (text ?? "").trim();
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      const parsed = JSON.parse(trimmed);
      return Array.isArray(parsed) ? parsed : [parsed];
    }
    return (text ?? "").split(/\r?\n/).filter((line) => line.startsWith("data: ")).map((line) => JSON.parse(line.slice(6)));
  };
  const post = async (body, session) => {
    const response = await fetch(`${url}/mcp`, {
      method: "POST",
      headers: { ...authHeaders, "Content-Type": "application/json", Accept: "application/json, text/event-stream", ...(session ? { "Mcp-Session-Id": session } : {}) },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(15000)
    });
    const text = await response.text();
    return { status: response.status, headers: response.headers, text, messages: parseMessages(text) };
  };
  const initialize = async () => {
    const response = await post({ jsonrpc: "2.0", id: `init-${++requestSequence}`, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "missing-session-lifecycle-fixture", version: "1.0" } } });
    assert.equal(response.status, 200, `initialize must be admitted, got ${response.status}: ${response.text.slice(0, 200)}`);
    assert.equal(response.messages[0].error, undefined, `initialize must succeed: ${JSON.stringify(response.messages[0].error)}`);
    const session = response.headers.get("mcp-session-id");
    assert.ok(session, "initialize must establish a session");
    return session;
  };
  const announce = async (session) => {
    const response = await post({ jsonrpc: "2.0", method: "notifications/initialized" }, session);
    assert.equal(response.status, 202, "initialized notification must be accepted within the session");
  };
  const ping = async (session, label = `ping-${++requestSequence}`) => {
    const response = await post({ jsonrpc: "2.0", id: label, method: "ping", params: {} }, session);
    assert.equal(response.status, 200, `ping within a live session must succeed: ${response.status} ${response.text.slice(0, 200)}`);
    return response;
  };
  // A stale-id POST must stay a 404 fail-closed envelope; only a
  // history-exhausted session varies the message (authoritative removal
  // reason), so the expected message is an argument.
  const stalePost = async (session, label, message = "Session not found") => {
    const response = await post({ jsonrpc: "2.0", id: label, method: "ping", params: {} }, session);
    assert.equal(response.status, 404, `stale-id POST must stay rejected with 404, got ${response.status}: ${response.text.slice(0, 200)}`);
    assert.deepEqual(response.messages[0], { jsonrpc: "2.0", error: { code: -32001, message }, id: null });
    return response;
  };
  const rawGet = async (session) => {
    const response = await fetch(`${url}/mcp`, { headers: { ...authHeaders, Accept: "text/event-stream", "Mcp-Session-Id": session }, signal: AbortSignal.timeout(15000) });
    const text = await response.text();
    return { status: response.status, text, body: JSON.parse(text) };
  };
  const rawDelete = async (session) => {
    const response = await fetch(`${url}/mcp`, { method: "DELETE", headers: { ...authHeaders, "Mcp-Session-Id": session }, signal: AbortSignal.timeout(15000) });
    const text = await response.text();
    return { status: response.status, text, body: JSON.parse(text) };
  };
  const rawNoSessionDelete = async () => {
    const response = await fetch(`${url}/mcp`, { method: "DELETE", headers: { ...authHeaders }, signal: AbortSignal.timeout(15000) });
    const text = await response.text();
    return { status: response.status, text, body: JSON.parse(text) };
  };
  const rawDiagnostics = async () => {
    const response = await fetch(`${url}/admin/diagnostics`, { headers: authHeaders, signal: AbortSignal.timeout(15000) });
    assert.equal(response.status, 200, "authenticated loopback diagnostics must be readable");
    const json = await response.json();
    assert.ok(json.connection, "diagnostics must include the connection block");
    return json;
  };
  const diagnostics = async () => (await rawDiagnostics()).connection;
  return { post, initialize, announce, ping, stalePost, rawGet, rawDelete, rawNoSessionDelete, diagnostics, rawDiagnostics };
}

const counterDelta = (before, after, key) => (after?.[key] ?? 0) - (before?.[key] ?? 0);
const failureDeltas = (before, after) => {
  const moved = {};
  for (const key of new Set([...Object.keys(before?.http_failure_reasons ?? {}), ...Object.keys(after?.http_failure_reasons ?? {})])) {
    const delta = counterDelta(before?.http_failure_reasons, after?.http_failure_reasons, key);
    if (delta !== 0) moved[key] = delta;
  }
  return moved;
};
const detailDelta = (before, after, key) => counterDelta(before?.missing_session_kinds, after?.missing_session_kinds, key);
const detailTotalDelta = (before, after) => (after?.missing_session_details ?? 0) - (before?.missing_session_details ?? 0);

const evidence = [];
const note = (line) => { evidence.push(line); console.log(`  ${line}`); };

const startServer = async (label, homeDir, workspaceDir) => {
  await fs.mkdir(workspaceDir, { recursive: true });
  const port = await freePort();
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^CODEXPRO_|^CODEBASE_BRIDGE_|^CODEX_HOME$/i.test(k)));
  Object.assign(env, {
    CODEXPRO_HOME: homeDir,
    CODEXPRO_ROOT: workspaceDir,
    CODEXPRO_HOST: "127.0.0.1",
    CODEXPRO_PORT: String(port),
    CODEXPRO_HTTP_TOKEN: randomBytes(32).toString("hex"),
    CODEXPRO_MAX_HTTP_SESSIONS: "2",
    CODEXPRO_HTTP_SESSION_TTL_MS: String(TTL_MS),
    CODEXPRO_TOOL_MODE: "full",
    CODEXPRO_BASH_MODE: "full",
    CODEXPRO_WRITE_MODE: "workspace",
    CODEXPRO_CODEX_SESSIONS: "off",
    CODEX_HOME: `${root}/codex`,
    CODEXPRO_CODEX_DIR: `${root}/codex`
  });
  for (const dir of ["OPERATION", "CHECKPOINT", "ACTIVITY", "TRUST", "JOB", "GOAL", "BATCH"]) env[`CODEXPRO_${dir}_DIR`] = `${homeDir}-${dir.toLowerCase()}`;
  const child = spawn(process.execPath, [entry], { cwd: process.cwd(), env, stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
  children.push(child);
  stderrs[label] = "";
  child.stderr.on("data", (c) => { stderrs[label] = (stderrs[label] + String(c)).slice(-8000); });
  child.stdout.resume();
  const driver = makeDriver(`http://127.0.0.1:${port}`, env.CODEXPRO_HTTP_TOKEN);
  for (let i = 0; i < 150 && !stderrs[label].includes("HTTP MCP listening"); i++) {
    if (child.exitCode !== null) throw new Error(`${label} fixture server exited: ${stderrs[label]}`);
    await delay(100);
  }
  assert(stderrs[label].includes("HTTP MCP listening"), `${label} fixture server not ready`);
  return { label, child, ...driver };
};

let instance2;
try {
  const instance1 = await startServer("one", `${root}/home-one`, `${root}/workspace-one`);

  // ---- F1: stale-id POST after TTL expiry -> known_removed(session_expired) ----
  let before = await instance1.diagnostics();
  const sessionOne = await instance1.initialize();
  await delay(TTL_MS + 1500);
  const f1 = await instance1.stalePost(sessionOne, "f1-stale-post");
  assert.equal(f1.status, 404);
  let after = await instance1.diagnostics();
  assert.deepEqual(failureDeltas(before, after), { session_expired: 1 }, "F1 must count exactly one session_expired failure and nothing else");
  assert.equal(detailDelta(before, after, "POST:session_expired"), 1, "F1 must classify the stale POST as POST:session_expired");
  assert.equal(detailTotalDelta(before, after), 1);
  note("F1 stale POST after TTL expiry -> 404 envelope + POST:session_expired");

  // ---- F2: stale-id POST after request-ID history exhaustion ----
  before = after;
  const exhausted = await instance1.initialize();
  await instance1.announce(exhausted);
  let crossing = null;
  let okBatches = 0;
  for (let base = 100; base < 100 + BATCH_LOOP_BOUND * BATCH_SIZE && !crossing; base += BATCH_SIZE) {
    const batch = Array.from({ length: BATCH_SIZE }, (_, i) => ({ jsonrpc: "2.0", id: base + i, method: "ping", params: {} }));
    const response = await instance1.post(batch, exhausted);
    if (response.status === 404) { crossing = response; break; }
    assert.equal(response.status, 200, `history batch dispatch failed: ${response.status} ${response.text.slice(0, 200)}`);
    for (const message of response.messages) assert.equal(message.error, undefined, `batch ping must not fail: ${JSON.stringify(message.error)}`);
    okBatches += 1;
  }
  assert.ok(crossing, "request-ID history never exhausted within the bounded batch loop");
  assert.equal(crossing.messages[0].error.code, -32001);
  assert.match(crossing.messages[0].error.message, /history exhausted/);
  assert.ok(okBatches * BATCH_SIZE < REQUEST_ID_HISTORY_CEILING, "crossing must happen near the documented ceiling");
  const f2 = await instance1.stalePost(exhausted, "f2-stale-post", "MCP session request-ID history exhausted. Initialize a new session and reconcile earlier operation receipts before retrying mutations.");
  assert.match(f2.messages[0].error.message, /history exhausted/, "a history-exhausted session must keep its varied envelope");
  after = await instance1.diagnostics();
  assert.deepEqual(failureDeltas(before, after), { session_history_exhausted: 2 }, "the crossing batch and the stale POST are exactly two history-exhausted failures");
  assert.equal(detailDelta(before, after, "POST:session_history_exhausted"), 2, "F2 must classify both arrivals as POST:session_history_exhausted");
  note(`F2 history exhaustion (${okBatches} ping batches, then the crossing 404) -> POST:session_history_exhausted x2`);

  // ---- F3: stale-id POST after capacity eviction -> known_removed(session_evicted) ----
  before = after;
  const sessionA = await instance1.initialize();
  const sessionB = await instance1.initialize();
  const sessionC = await instance1.initialize(); // capacity 2: this evicts the oldest idle session A
  assert.ok(sessionA && sessionB && sessionC && sessionA !== sessionC, "three initializations must yield distinct sessions");
  const f3 = await instance1.stalePost(sessionA, "f3-stale-post");
  assert.equal(f3.status, 404);
  after = await instance1.diagnostics();
  assert.deepEqual(failureDeltas(before, after), { session_evicted: 1 }, "F3 must count exactly one session_evicted failure");
  assert.equal(detailDelta(before, after, "POST:session_evicted"), 1, "F3 must classify the evicted-id POST as POST:session_evicted");
  note("F3 stale POST after capacity eviction -> POST:session_evicted");

  // ---- F5: stale-id GET and stale-id DELETE -> the same split by method ----
  before = after;
  const staleGet = await instance1.rawGet(sessionA);
  assert.equal(staleGet.status, 404, "stale-id GET must stay rejected with 404");
  assert.deepEqual(staleGet.body, STALE_ENVELOPE);
  const sessionD = await instance1.initialize(); // evicts session B
  const staleDelete = await instance1.rawDelete(sessionB);
  assert.equal(staleDelete.status, 404, "stale-id DELETE must stay rejected with 404");
  assert.deepEqual(staleDelete.body, STALE_ENVELOPE);
  after = await instance1.diagnostics();
  assert.deepEqual(failureDeltas(before, after), { session_evicted: 2 }, "F5 must count exactly two session_evicted failures");
  assert.equal(detailDelta(before, after, "GET:session_evicted"), 1, "F5 must classify the stale GET by its method");
  assert.equal(detailDelta(before, after, "DELETE:session_evicted"), 1, "F5 must classify the stale DELETE by its method");
  note("F5 stale GET and stale DELETE -> GET:session_evicted + DELETE:session_evicted");

  // ---- F6: fresh reconnect that re-initializes -> no failure counters move ----
  before = after;
  const sessionE = await instance1.initialize(); // evicts session C silently; retirements are not failures
  await instance1.announce(sessionE);
  await instance1.ping(sessionE);
  after = await instance1.diagnostics();
  assert.deepEqual(failureDeltas(before, after), {}, "F6 happy-path reconnect must not move any failure counter");
  assert.equal(detailTotalDelta(before, after), 0, "F6 must not move any stale-session detail counter");
  note("F6 reconnect that re-initializes -> zero failure/detail counter movement");

  // ---- Verdict direction 1: known-removed churn must stay healthy ----
  let connection = await waitFor(async () => {
    const current = await instance1.diagnostics();
    return current.state === "healthy" ? current : null;
  }, { tries: 300, pauseMs: 100 });
  assert.ok(connection, "after known-removed churn plus a healthy reconnect the verdict must be healthy");
  assert.equal(connection.http_failure_reasons.session_expired, 1);
  assert.equal(connection.http_failure_reasons.session_history_exhausted, 2);
  assert.equal(connection.http_failure_reasons.session_evicted, 3);
  assert.equal(connection.http_failure_reasons.unknown_session, 0);
  assert.equal(connection.http_failure_reasons.missing_session, 0, "no arrival in this suite may land in the no-header missing_session bucket");
  assert.equal(connection.http_failure_reasons.missing_session_reinitialize, 0);
  assert.deepEqual(connection.missing_session_kinds, {
    "POST:session_expired": 1,
    "POST:session_history_exhausted": 2,
    "POST:session_evicted": 1,
    "GET:session_evicted": 1,
    "DELETE:session_evicted": 1
  }, "sanitized detail counters must split exactly by method and lifecycle origin");
  assert.equal(connection.missing_session_details, 6, "the detail total must equal the sum of the observed kinds");
  assert.ok(connection.recent_session_or_transport_failures >= 5, "known-removed churn stays fully visible in the recent failure sample");
  assert.equal(connection.recent_expected_session_churn, connection.recent_session_or_transport_failures, "every recent session failure in this phase is known-removed churn");
  assert.equal(connection.sessionless_arrivals, 0, "stale-id traffic must not leak into the informational sessionless bucket either");
  assert.equal(connection.response_evidence, "local_http_only_not_client_delivery");
  note(`verdict after F1/F2/F3/F5/F6: state=${connection.state}, known-removed churn=${connection.recent_expected_session_churn} (healthy, not suppressed)`);

  // ---- F9: no-session DELETE cleanup churn -> counted, not degrading ----
  // Live evidence (0.38.3 operator session): the OpenAI tunnel client sends
  // DELETE /mcp with NO session header 23 times during one healthy
  // conversation as per-connection cleanup for sessions it does not hold.
  // Nothing exists to remove and the 400 envelope is protocol-correct, so
  // this traffic keeps every failure counter but must not degrade the
  // verdict; a response-expecting POST without a session stays suspect.
  before = await instance1.diagnostics();
  for (let i = 1; i <= 4; i += 1) await instance1.rawNoSessionDelete();
  await instance1.ping(sessionE); // trailing ok response so the verdict reflects the failure history
  after = await instance1.diagnostics();
  assert.deepEqual(failureDeltas(before, after), { missing_session: 4 }, "F9 no-session DELETEs must count as missing_session failures");
  assert.equal(detailDelta(before, after, "DELETE:no_session"), 4, "F9 must attribute the no-session DELETEs by method");
  connection = await waitFor(async () => {
    const current = await instance1.diagnostics();
    return current.state === "healthy" ? current : null;
  }, { tries: 300, pauseMs: 100 });
  assert.ok(connection, "four no-session DELETEs must not degrade a healthy verdict (expected client cleanup churn)");
  assert.ok(connection.recent_expected_session_churn >= 4, "the DELETE churn must stay visible in the expected-churn counter");
  note(`F9 no-session DELETE x4 -> counted as missing_session failures, verdict stays healthy, churn=${connection.recent_expected_session_churn}`);

  // ---- F4: never-seen ids -> never_seen and a degraded verdict ----
  before = await instance1.diagnostics();
  for (let i = 1; i <= 3; i += 1) await instance1.stalePost(randomUUID(), `f4-never-seen-${i}`);
  await instance1.ping(sessionE); // trailing ok response so the verdict reflects the failure history, not a failing tail
  connection = await waitFor(async () => {
    const current = await instance1.diagnostics();
    return current.state === "degraded" ? current : null;
  }, { tries: 300, pauseMs: 100 });
  assert.ok(connection, "three never-seen stale-id POSTs must degrade the verdict");
  assert.deepEqual(failureDeltas(before, connection), { unknown_session: 3 }, "never-seen ids must count exactly as unknown_session failures");
  assert.equal(detailDelta(before, connection, "POST:never_seen"), 3, "F4 must classify the forged ids as POST:never_seen");
  assert.equal(connection.last_http_failure_reason, "unknown_session");
  assert.ok(connection.recent_expected_session_churn >= 5, "known-removed churn remains visible while never-seen traffic degrades");
  note(`verdict after F4: state=${connection.state}, unknown_session=3, POST:never_seen=3 (never-seen stays suspect)`);

  // ---- F8: no-header genuine failures -> no_session, still suspect ----
  // The live 0.38.2 sample's missing_session failures are predominantly the
  // no-header bucket (a response-expecting POST or a DELETE with no
  // Mcp-Session-Id at all), so method-level attribution must cover it too.
  before = await instance1.diagnostics();
  const noSessionPost = await instance1.post({ jsonrpc: "2.0", id: "f8-no-session-post", method: "ping", params: {} }, undefined);
  assert.equal(noSessionPost.status, 400, "a response-expecting POST without a session header must stay a 400 fail-closed envelope");
  assert.deepEqual(noSessionPost.messages[0], { jsonrpc: "2.0", error: { code: -32000, message: "Bad Request: Mcp-Session-Id header is required" }, id: null });
  const noSessionDelete = await instance1.rawNoSessionDelete();
  assert.equal(noSessionDelete.status, 400, "a DELETE without a session header must stay a 400 fail-closed envelope");
  assert.deepEqual(noSessionDelete.body, { jsonrpc: "2.0", error: { code: -32000, message: "Bad Request: Mcp-Session-Id header is required" }, id: null });
  await instance1.ping(sessionE); // trailing ok response so the verdict reflects the failure history
  connection = await waitFor(async () => {
    const current = await instance1.diagnostics();
    return current.state === "degraded" ? current : null;
  }, { tries: 300, pauseMs: 100 });
  assert.ok(connection, "no-header genuine failures must keep the verdict degraded (no_session stays suspect)");
  assert.deepEqual(failureDeltas(before, connection), { missing_session_reinitialize: 1, missing_session: 1 },
    "F8 must count the no-header POST as missing_session_reinitialize and the no-header DELETE as missing_session");
  assert.equal(detailDelta(before, connection, "POST:no_session"), 1, "F8 must attribute the no-header POST by method");
  assert.equal(detailDelta(before, connection, "DELETE:no_session"), 1, "F8 must attribute the no-header DELETE by method");
  note("F8 no-header POST/DELETE -> POST:no_session + DELETE:no_session, verdict stays degraded");

  // ---- F7: restart-stale simulation against a fresh store ----
  const formerSessionId = sessionE;
  instance2 = await startServer("two", `${root}/home-two`, `${root}/workspace-two`);
  const twoBefore = await instance2.diagnostics();
  assert.equal(twoBefore.request_arrivals, 0, "the fresh instance must start with no arrivals");
  const freshSession = await instance2.initialize();
  assert.notEqual(freshSession, formerSessionId);
  const replay = await instance2.stalePost(formerSessionId, "f7-restart-replay");
  assert.equal(replay.status, 404);
  for (let i = 1; i <= 40; i += 1) await instance2.stalePost(randomUUID(), `f7-forged-${i}`);
  const twoAfter = await instance2.diagnostics();
  assert.deepEqual(failureDeltas(twoBefore, twoAfter), { unknown_session: 41 }, "on the fresh instance the replayed id and all forged ids are never-seen");
  assert.equal(detailDelta(twoBefore, twoAfter, "POST:never_seen"), 41, "F7 must classify the restart-stale replay as POST:never_seen");
  note("F7 real former id replayed against a fresh instance -> POST:never_seen (restart case documented)");

  // ---- Resource hygiene: transports drain, retirements are exact, memory is bounded ----
  const drain = async (server) => waitFor(async () => {
    const current = await server.diagnostics();
    return current.active_sessions === 0 ? current : null;
  }, { tries: 60, pauseMs: 3000 });
  const [drainedOne, drainedTwo] = await Promise.all([drain(instance1), drain(instance2)]);
  assert.ok(drainedOne && drainedTwo, "transports must drain back to the baseline after TTL pruning");
  assert.equal(drainedOne.session_capacity_reached, false);
  assert.deepEqual(drainedOne.session_retirements, { expired: 3, evicted: 3, history_exhausted: 1 }, "instance one retirements must be exactly the driven lifecycle mix");
  assert.equal(drainedTwo.session_capacity_reached, false);
  assert.deepEqual(drainedTwo.session_retirements, { expired: 1, evicted: 0, history_exhausted: 0 }, "instance two must retire only its own session");
  note(`drains: instance one retirements=${JSON.stringify(drainedOne.session_retirements)}, instance two retirements=${JSON.stringify(drainedTwo.session_retirements)}, both active_sessions=0`);

  // removedSessions is bounded AND TTL-pruned: the id retired longest ago now
  // classifies as never_seen again because the removal memory aged out.
  const lateBefore = drainedOne;
  await instance1.stalePost(sessionOne, "post-drain-replay");
  const late = await instance1.diagnostics();
  assert.deepEqual(failureDeltas(lateBefore, late), { unknown_session: 1 }, "the long-removed id must reclassify as unknown_session once removal memory is pruned");
  assert.equal(detailDelta(lateBefore, late, "POST:never_seen"), 1, "the bounded removal memory must age out with the TTL, not grow forever");
  note("prune evidence: TTL-expired id reclassified known_removed -> never_seen once the bounded removal memory aged out");

  // Telemetry stores stay within their caps on both instances.
  for (const pair of [["one", instance1], ["two", instance2]]) {
    const full = await pair[1].rawDiagnostics();
    assert.ok(Object.keys(full.telemetry.counters).length <= 512, `${pair[0]} telemetry counter store must stay bounded`);
    assert.ok(full.telemetry.recent_events.length <= 128, `${pair[0]} telemetry event ring must stay bounded`);
  }
  note("bounded stores: telemetry counters within 512 keys, event ring within 128 on both instances");
  console.log("Missing-session lifecycle evidence passed");
} catch (error) {
  console.error(error);
  for (const label of Object.keys(stderrs)) console.error(`fixture ${label} stderr:\n${stderrs[label]}`);
  if (evidence.length) console.error(`flows observed:\n${evidence.map((line) => `  ${line}`).join("\n")}`);
  throw error;
} finally {
  for (const child of children) {
    if (child.exitCode === null) child.kill("SIGTERM");
  }
  await Promise.all(children.map((child) => Promise.race([once(child, "exit"), delay(8000)])));
  for (const child of children) {
    if (child.exitCode === null && child.signalCode === null) {
      child.kill("SIGKILL");
      await once(child, "exit");
    }
  }
}
