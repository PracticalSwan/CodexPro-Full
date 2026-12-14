// Missing-session ORIGIN evidence suite.
//
// Live observation (installed 0.37.2, ChatGPT/OpenAI-tunnel qualification):
// connection diagnostics recorded 11 genuine missing_session failures across
// 51 arrivals, separately from the already-informational sessionless probes.
// A genuine missing_session arrival is a POST that carries a JSON-RPC request
// id (expects a response) but no Mcp-Session-Id header, rejected before
// dispatch. The operator confirms that rejection is protocol-correct; the
// open question is WHICH REAL CLIENT FLOW emits such arrivals.
//
// This suite drives the MCP TypeScript SDK client (@modelcontextprotocol/client,
// the same client library the repo's own smoke suites use) through realistic
// connection flows against a task-owned fixture HTTP server and records, per
// /mcp arrival on the wire: method, path, Mcp-Session-Id header presence,
// JSON-RPC id presence, JSON-RPC method name, user-agent, origin, body byte
// size and response status. Redaction: session-id values, tokens and payload
// contents are never recorded (presence booleans and byte counts only); the
// bounded capture is written to <fixture>/captures/mcp-arrivals.jsonl and
// summarized to stdout.
//
// Flows (labels used in the capture and assertions):
//   P  modern auto-mode client connect (versionNegotiation { mode: "auto" }):
//      the SDK's era-negotiation probe posts server/discover with a request id
//      BEFORE any initialize, sessionless by construction.
//   A  default legacy-mode client connect + normal traffic.
//   C  a second concurrent client instance sharing nothing.
//   B1 a fresh transport used without re-initializing (client restart /
//      reconnect that skips the initialize handshake), then a naive retry.
//   B2 official-API variant: transport.terminateSession() and then the client
//      keeps talking without re-initializing.
//   E  protocol-expected sessionless probes (GET /mcp, notification-only POST).
//   D  rapid reconnect loops that DO re-initialize every time (abrupt closes,
//      no DELETE, like a crash-restart loop).
//
// Current-build truth pinned here (protocol handling stays untouched):
//   - every id-bearing sessionless POST gets the same fail-closed 400
//     "Mcp-Session-Id header is required" envelope, client-visible and
//     server-counted identically;
//   - flows P/B1/B2 produce them; flows A/C/D/E do not;
//   - the auto-mode probe is ROUTINE client behavior: the client treats the
//     400 as legacy-era evidence, initializes, and works — so under the
//     current classification every modern-client connection contributes one
//     "failure" to connection diagnostics and 4 such arrivals leave the
//     deployment reported as degraded. This is the evidence base for the
//     diagnostics split correction (see the plan), not a protocol defect:
//     the server drops no valid header (src/http.ts only receives; the only
//     forwarder is the external tunnel-client process spawned with
//     auth-only --mcp.extra-headers in scripts/codexpro.mjs).
// NOTE for the correction: if id-bearing sessionless arrivals are re-labeled
// (e.g. a discovery-probe or missing_session_reinitialize split), exactly the
// http_failure_reasons/sessionless/state block near the end needs updating;
// the wire-level and envelope-level pins must keep passing unchanged.
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import net from "node:net";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { setTimeout as delay } from "node:timers/promises";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { fixtureDir } from "./smoke-fixtures.mjs";

const root = await fixtureDir("codexpro-missing-session-origin-");
const workspace = path.join(root, "workspace");
await fs.mkdir(workspace, { recursive: true });
const port = await new Promise((resolve, reject) => {
  const s = net.createServer();
  s.on("error", reject);
  s.listen(0, "127.0.0.1", () => {
    const p = s.address().port;
    s.close((error) => (error ? reject(error) : resolve(p)));
  });
});
const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^CODEXPRO_|^CODEBASE_BRIDGE_|^CODEX_HOME$/i.test(k)));
Object.assign(env, {
  CODEXPRO_HOME: `${root}/home`,
  CODEXPRO_ROOT: workspace,
  CODEXPRO_HOST: "127.0.0.1",
  CODEXPRO_PORT: String(port),
  CODEXPRO_ALLOW_NO_HTTP_TOKEN: "1",
  CODEXPRO_TOOL_MODE: "full",
  CODEXPRO_BASH_MODE: "full",
  CODEXPRO_WRITE_MODE: "workspace",
  CODEXPRO_CODEX_SESSIONS: "off",
  CODEX_HOME: `${root}/codex`,
  CODEXPRO_CODEX_DIR: `${root}/codex`
});
for (const dir of ["OPERATION", "CHECKPOINT", "ACTIVITY", "TRUST", "JOB", "GOAL", "BATCH"]) env[`CODEXPRO_${dir}_DIR`] = `${root}/${dir.toLowerCase()}`;
const entry = process.argv[2] || "dist/http.js";
const child = spawn(process.execPath, [entry], { cwd: process.cwd(), env, stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
let stderr = "";
child.stderr.on("data", (c) => { stderr = (stderr + String(c)).slice(-8000); });
child.stdout.resume();
const exit = once(child, "exit");
const base = `http://127.0.0.1:${port}`;
const url = `${base}/mcp`;
const MISSING_SESSION_ENVELOPE = {
  jsonrpc: "2.0",
  error: { code: -32000, message: "Bad Request: Mcp-Session-Id header is required" },
  id: null
};

// ---- instrumented capture: one redacted JSON line per /mcp wire arrival ----
const realFetch = globalThis.fetch;
const capturesDir = path.join(root, "captures");
const arrivalsLog = path.join(capturesDir, "mcp-arrivals.jsonl");
await fs.mkdir(capturesDir, { recursive: true });
const CAPTURE_LIMIT = 400;
let flowLabel = "(setup)";
let captureSeq = 0;
const wire = [];
globalThis.fetch = async (input, init) => {
  const target = typeof input === "string" || input instanceof URL ? new URL(String(input)) : new URL(input.url);
  if (target.pathname !== "/mcp") return realFetch(input, init);
  const method = String(init?.method ?? "GET").toUpperCase();
  const headers = new Headers(init?.headers);
  const bodyText = typeof init?.body === "string" ? init.body : null;
  let rpcMethod = null, hasRpcId = false, batch = false;
  if (bodyText !== null) {
    try {
      const parsed = JSON.parse(bodyText);
      batch = Array.isArray(parsed);
      for (const item of batch ? parsed : [parsed]) {
        if (item && typeof item === "object" && typeof item.method === "string") {
          rpcMethod = rpcMethod === null ? item.method : `${rpcMethod}+${item.method}`;
          if (typeof item.id === "string" || (typeof item.id === "number" && Number.isFinite(item.id))) hasRpcId = true;
        }
      }
    } catch { rpcMethod = "(unparsable)"; }
  }
  const response = await realFetch(input, init);
  const userAgent = headers.get("user-agent");
  const origin = headers.get("origin");
  const record = {
    seq: ++captureSeq,
    flow: flowLabel,
    method,
    path: target.pathname,
    session_header: headers.has("mcp-session-id"),
    rpc_method: rpcMethod,
    has_rpc_id: hasRpcId,
    batch,
    user_agent: userAgent === null ? null : String(userAgent).slice(0, 60),
    origin,
    body_bytes: bodyText === null ? 0 : Buffer.byteLength(bodyText),
    status: response.status
  };
  wire.push(record);
  if (wire.length <= CAPTURE_LIMIT) await fs.appendFile(arrivalsLog, JSON.stringify(record) + "\n");
  return response;
};

const diagnostics = async () => {
  const response = await realFetch(`${base}/admin/diagnostics`, { signal: AbortSignal.timeout(10000) });
  assert.equal(response.status, 200, "tokenless loopback diagnostics must be readable");
  const json = await response.json();
  assert.ok(json.connection, "admin diagnostics must include the connection block");
  return json.connection;
};
const missingSoFar = async () => { const d = await diagnostics(); return (d.http_failure_reasons.missing_session ?? 0) + (d.http_failure_reasons.missing_session_reinitialize ?? 0); };
const flowRecords = (label) => wire.filter((r) => r.flow === label);
const clients = [];
const connectClient = async (label, options = {}) => {
  const transport = new StreamableHTTPClientTransport(new URL(url));
  const client = new Client({ name: "missing-session-origin-fixture", version: "1.0" }, options);
  await client.connect(transport);
  clients.push(client);
  assert.ok(transport.sessionId, `${label}: connect must complete the initialize handshake and hold a session`);
  return { client, transport };
};

try {
  for (let i = 0; i < 150 && !stderr.includes("HTTP MCP listening"); i++) {
    if (child.exitCode !== null) throw new Error(`fixture server exited: ${stderr}`);
    await delay(100);
  }
  assert(stderr.includes("HTTP MCP listening"), "fixture server not ready");

  // ---- Flow P: modern auto-mode client connect ----
  flowLabel = "P auto-mode modern client connect";
  const beforeP = await missingSoFar();
  const modern = await connectClient(flowLabel, { versionNegotiation: { mode: "auto" } });
  const probes = flowRecords(flowLabel).filter((r) => r.rpc_method === "server/discover");
  assert.equal(probes.length, 1, `auto-mode connect must send exactly one server/discover probe, got ${JSON.stringify(flowRecords(flowLabel))}`);
  assert.equal(probes[0].method, "POST");
  assert.equal(probes[0].session_header, false, "the negotiation probe cannot carry a session: it precedes initialize");
  assert.equal(probes[0].has_rpc_id, true, "the probe expects a response: its id-bearing sessionless arrival is counted informationally as a discovery probe");
  assert.ok(probes[0].body_bytes > 0);
  assert.equal(probes[0].status, 400);
  const modernList = await modern.client.listTools();
  assert.ok(Array.isArray(modernList.tools) && modernList.tools.length > 0, "auto-mode client must fall back to legacy initialize and work");
  const modernListRecords = flowRecords(flowLabel).filter((r) => r.rpc_method === "tools/list");
  assert.equal(modernListRecords.length, 1);
  assert.equal(modernListRecords[0].session_header, true, "post-handshake traffic must carry the session header");
  assert.equal(modernListRecords[0].status, 200);
  const afterP = await missingSoFar();
  assert.equal(afterP - beforeP, 0, "the routine modern-client negotiation probe is informational (sessionless_discovery_probe), not a genuine missing_session failure");
  assert.ok(modern.transport.sessionId !== null);

  // ---- Flow A: default legacy-mode client + normal traffic (stays connected) ----
  flowLabel = "A default legacy client normal traffic";
  const beforeA = await missingSoFar();
  const alpha = await connectClient(flowLabel);
  await alpha.client.ping();
  const alphaFlow = flowRecords(flowLabel);
  assert.equal(alphaFlow.filter((r) => r.rpc_method === "server/discover").length, 0, "default-mode connect sends no probe");
  assert.equal(alphaFlow.filter((r) => r.rpc_method === "initialize").length, 1);
  assert.equal(alphaFlow.find((r) => r.rpc_method === "initialize").status, 200, "initialize is the one sessionless POST a correct client sends");
  for (const record of alphaFlow.filter((r) => r.rpc_method === "ping" || r.rpc_method === "tools/list")) {
    assert.equal(record.session_header, true, `normal traffic must carry the session header: ${JSON.stringify(record)}`);
    assert.equal(record.status, 200);
  }
  assert.equal((await missingSoFar()) - beforeA, 0, "a correctly initialized client must produce zero missing_session failures");

  // ---- Flow C: second concurrent client instance sharing nothing ----
  flowLabel = "C second concurrent client";
  const beforeC = await missingSoFar();
  const beta = await connectClient(flowLabel);
  assert.notEqual(beta.transport.sessionId, alpha.transport.sessionId, "concurrent clients must hold distinct sessions");
  await beta.client.listTools();
  await alpha.client.ping();
  for (const record of flowRecords(flowLabel).filter((r) => r.session_header === false && r.rpc_method !== "initialize")) {
    assert.fail(`concurrent normal traffic emitted a sessionless non-initialize arrival: ${JSON.stringify(record)}`);
  }
  assert.equal((await missingSoFar()) - beforeC, 0, "a second concurrent client must produce zero missing_session failures");

  // ---- Flow B1: fresh transport used WITHOUT re-initializing (client restart) ----
  flowLabel = "B1 restart without re-initialize";
  const beforeB1 = await missingSoFar();
  const restarted = new StreamableHTTPClientTransport(new URL(url));
  await restarted.start();
  let b1Error = null;
  try {
    // The naive reconnect behavior: recreate the transport, resend the pending
    // request, skip the initialize handshake. The SDK transport has no session
    // id, so the POST carries a JSON-RPC id but no Mcp-Session-Id header.
    await restarted.send({ jsonrpc: "2.0", id: "origin-restart-1", method: "tools/list", params: {} });
  } catch (error) {
    b1Error = error;
  }
  assert.ok(b1Error instanceof Error, "the sessionless response-expecting POST must be rejected toward the client");
  const b1Records = flowRecords(flowLabel).filter((r) => r.rpc_method === "tools/list");
  assert.equal(b1Records.length, 1);
  assert.equal(b1Records[0].session_header, false);
  assert.equal(b1Records[0].has_rpc_id, true);
  assert.equal(b1Records[0].status, 400);
  // The naive retry loop repeats the same failure (raw replication so the exact
  // client-visible envelope is pinned in this suite too; the wrapped fetch keeps
  // the retry in the capture).
  const retryResponse = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: "origin-restart-2", method: "ping", params: {} }),
    signal: AbortSignal.timeout(10000)
  });
  assert.equal(retryResponse.status, 400);
  assert.deepEqual(await retryResponse.json(), MISSING_SESSION_ENVELOPE);
  assert.equal((await missingSoFar()) - beforeB1, 2, "each retried id-bearing sessionless POST is one genuine client-must-reinitialize failure");
  await restarted.close().catch(() => {});

  // ---- Flow B2: official API — terminateSession then keep talking ----
  flowLabel = "B2 terminateSession then keep talking";
  const beforeB2 = await missingSoFar();
  await alpha.transport.terminateSession();
  let b2Error = null;
  try {
    await alpha.client.ping();
  } catch (error) {
    b2Error = error;
  }
  assert.ok(b2Error instanceof Error, "talking after teardown without re-initializing must fail toward the client");
  const b2Records = flowRecords(flowLabel).filter((r) => r.rpc_method === "ping");
  assert.equal(b2Records.length, 1);
  assert.equal(b2Records[0].session_header, false, "terminateSession clears the client-side session id: the next request is sessionless");
  assert.equal(b2Records[0].has_rpc_id, true);
  assert.equal(b2Records[0].status, 400);
  assert.equal((await missingSoFar()) - beforeB2, 1, "the keep-talking-after-teardown POST is one genuine client-must-reinitialize failure");
  // Close immediately so the SDK's GET-stream reconnect timer (cancelled by
  // close) can never add arrivals to this window.
  await alpha.client.close();
  assert.equal(flowRecords(flowLabel).filter((r) => r.method === "GET").length, 0, "no sessionless GET retries may land in this window");
  await beta.client.close();

  // ---- Flow E: protocol-expected sessionless probes (negative controls) ----
  flowLabel = "E sessionless probes";
  const beforeE = await missingSoFar();
  const probeGet = await fetch(url, { headers: { Accept: "text/event-stream" }, signal: AbortSignal.timeout(10000) });
  assert.equal(probeGet.status, 400);
  assert.deepEqual(await probeGet.json(), MISSING_SESSION_ENVELOPE);
  const probeNotification = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    signal: AbortSignal.timeout(10000)
  });
  assert.equal(probeNotification.status, 400);
  assert.deepEqual(await probeNotification.json(), MISSING_SESSION_ENVELOPE);
  assert.equal((await missingSoFar()) - beforeE, 0, "sessionless probes without a request id stay informational, never missing_session");

  // ---- Flow D: rapid reconnect loops that re-initialize every time ----
  flowLabel = "D rapid reconnect loop";
  const beforeD = await missingSoFar();
  const iterations = 3;
  for (let i = 1; i <= iterations; i++) {
    flowLabel = `D rapid reconnect loop #${i}`;
    const rapid = await connectClient(flowLabel);
    await rapid.client.ping();
    const pingRecords = flowRecords(flowLabel).filter((r) => r.rpc_method === "ping");
    assert.equal(pingRecords.length, 1);
    assert.equal(pingRecords[0].session_header, true, "each reconnect that re-initializes must send session-bound traffic");
    assert.equal(pingRecords[0].status, 200);
    // Abrupt close like a crash-restart: no DELETE, session lingers until TTL.
    await rapid.client.close();
  }
  assert.equal((await missingSoFar()) - beforeD, 0, "proper reconnect-with-reinitialize loops must produce zero missing_session failures");

  // ---- Classified evidence: current diagnostics truth for this exact mix ----
  let connection;
  for (let i = 0; i < 60; i++) {
    connection = await diagnostics();
    if (connection.request_arrivals >= wire.length) break;
    await delay(50);
  }
  assert.equal(connection.request_arrivals, wire.length, `every /mcp wire arrival must be counted exactly once: diagnostics=${connection.request_arrivals} captured=${wire.length}`);
  assert.equal(connection.http_failure_reasons.missing_session_reinitialize, 3,
    "exactly the three id-bearing sessionless POSTs (2 restart-without-reinitialize + 1 keep-talking-after-teardown) are genuine client-must-reinitialize failures");
  assert.equal(connection.http_failure_reasons.missing_session, 0,
    "the era-negotiation probe is informational, never a missing_session failure");
  assert.deepEqual(connection.sessionless_kinds, { sessionless_get: 1, sessionless_notification: 1, sessionless_discovery_probe: 1 },
    "the negotiation probe joins the two no-id probes as informational and separate");
  assert.equal(connection.sessionless_arrivals, 3);
  assert.equal(connection.last_http_failure_reason, "missing_session_reinitialize");
  assert.equal(connection.state, "degraded",
    "current semantics: 3+ recent genuine failures degrade the view even when a share is routine modern-client negotiation");
  assert.ok(connection.recent_session_or_transport_failures >= 3);
  assert.ok(connection.active_sessions >= 1, "the healthy concurrent session and lingering reconnect sessions must be visible");
  for (const field of ["state", "request_arrivals", "dispatches", "completions", "responses", "auth_failures", "http_failure_reasons", "last_http_failure_reason", "active_sessions", "sessionless_arrivals", "sessionless_kinds", "recent_http_failures", "recent_session_or_transport_failures", "response_evidence"]) {
    assert.ok(field in connection, `diagnostics must keep the existing connection field: ${field}`);
  }

  // ---- Evidence summary (stdout) ----
  const classify = (r) => {
    if (r.session_header && r.status < 400) return "session-bound OK";
    if (r.rpc_method === "initialize" && r.status === 200) return "legitimate handshake (sessionless initialize)";
    if (r.session_header === false && r.has_rpc_id && r.status === 400) {
      if (r.rpc_method === "server/discover") return "GENUINE missing_session: modern-client era-negotiation probe (client expects the error and falls back to initialize)";
      return "GENUINE missing_session: client restart / teardown without re-initialize (client must re-initialize)";
    }
    if (r.session_header === false && !r.has_rpc_id && r.status === 400) {
      return r.method === "GET" ? "informational sessionless_get probe" : "informational sessionless_notification";
    }
    return `unexpected (${r.status})`;
  };
  console.log("Per-arrival origin evidence (redacted; full log in captures/mcp-arrivals.jsonl):");
  for (const record of wire) {
    console.log(`  #${String(record.seq).padStart(2, "0")} [${record.flow}] ${record.method} ${record.rpc_method ?? "-"} id=${record.has_rpc_id ? "yes" : "no"} sess=${record.session_header ? "yes" : "no"} ${record.body_bytes}B -> ${record.status}  ${classify(record)}`);
  }
  console.log(`Origin verdict: id-bearing sessionless POSTs come ONLY from flows P/B1/B2 ` +
    `(${wire.filter((r) => !r.session_header && r.has_rpc_id && r.rpc_method !== "initialize" && r.status === 400).length} arrivals); ` +
    `initialized traffic, concurrent clients, rapid re-initializing reconnect loops and no-id probes never produce them.`);
  console.log(`connection_diagnostics: missing_session=${connection.http_failure_reasons.missing_session} sessionless=${connection.sessionless_arrivals} kinds=${JSON.stringify(connection.sessionless_kinds)} state=${connection.state}`);
  console.log("Missing-session origin evidence passed");
} catch (error) {
  console.error(error);
  console.error(`fixture stderr:\n${stderr}`);
  if (wire.length) console.error(`wire observed:\n${wire.map((r) => `  ${JSON.stringify(r)}`).join("\n")}`);
  throw error;
} finally {
  for (const client of clients.reverse()) await client.close().catch(() => {});
  if (child.exitCode === null) child.kill("SIGTERM");
  await Promise.race([exit, delay(8000)]);
  if (child.exitCode === null && child.signalCode === null) {
    child.kill("SIGKILL");
    await exit;
  }
}
