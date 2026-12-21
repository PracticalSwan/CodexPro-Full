// Missing-session diagnostics truthfulness evidence suite.
//
// Live observation (installed 0.37.2): connection diagnostics recorded 10
// missing_session failures across 48 arrivals during normal use, because every
// sessionless arrival (ChatGPT-style GET /mcp re-probes after a restart,
// tunnel/toolbox health probes, notification-only POSTs, reconnecting clients)
// was counted as a connection FAILURE even though the 400 session-error
// envelope is correct fail-closed protocol handling. That reports a healthy
// deployment as degraded and misleads operators.
//
// This suite reproduces the realistic sessionless arrival mix on a task-owned
// HTTP server and asserts the corrected classification precisely:
//   - sessionless-but-expected arrivals (GET /mcp without a session header,
//     notification-only POSTs without a session header) still receive the same
//     400 session-error envelope (admission stays fail-closed) but are counted
//     informationally in the additive connection_diagnostics fields
//     `sessionless_arrivals` / `sessionless_kinds`, NOT in http_failure_reasons;
//   - genuine failures keep their sanitized reason: a POST that expects a
//     response but carries no session still records http_failure_reasons
//     .missing_session exactly once and no more.
// The MCP connection_diagnostics tool must show the same truthful failure view.
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import net from "node:net";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { setTimeout as delay } from "node:timers/promises";
import { fixtureDir } from "./smoke-fixtures.mjs";

const root = await fixtureDir("codexpro-missing-session-diag-");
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
const url = `http://127.0.0.1:${port}`;
const SESSION_ENVELOPE = {
  jsonrpc: "2.0",
  error: { code: -32000, message: "Bad Request: Mcp-Session-Id header is required" },
  id: null
};
const arrivals = [];
let session;
let json;
let connection;

const getMcp = async (label, accept = "text/event-stream") => {
  const response = await fetch(`${url}/mcp`, { headers: { Accept: accept }, signal: AbortSignal.timeout(10000) });
  const body = await response.json().catch(() => null);
  arrivals.push({ label, arrival: `${response.status === 400 ? "sessionless" : "routed"} GET`, status: response.status, classification: response.status === 400 && JSON.stringify(body) === JSON.stringify(SESSION_ENVELOPE) ? "informational (sessionless probe)" : "unexpected" });
  return { status: response.status, body };
};
const parseBody = (text) => {
  if (!text) return null;
  if (text.startsWith("event:") || text.includes("\nevent:") || (text.includes("data:") && !text.trimStart().startsWith("{"))) {
    const data = text.split(/\r?\n/).filter((line) => line.startsWith("data: ")).at(-1);
    assert.ok(data, `unexpected empty SSE body: ${text.slice(0, 200)}`);
    return JSON.parse(data.slice(6));
  }
  return JSON.parse(text);
};
const postMcp = async (label, payload, { withSession = false } = {}) => {
  const headers = { "Content-Type": "application/json", Accept: "application/json, text/event-stream" };
  if (withSession && session) headers["Mcp-Session-Id"] = session;
  const response = await fetch(`${url}/mcp`, { method: "POST", headers, body: JSON.stringify(payload), signal: AbortSignal.timeout(10000) });
  const body = parseBody(await response.text());
  arrivals.push({ label, arrival: `POST ${payload.method}${payload.id === undefined && !Array.isArray(payload) ? " (notification-only)" : " (expects response)"}`, status: response.status, classification: classifyPost(payload, response.status, body) });
  return { status: response.status, body, sessionHeader: response.headers.get("mcp-session-id") };
};
function classifyPost(payload, status, body) {
  const expectsResponse = payload.id !== undefined;
  if (status === 400 && JSON.stringify(body) === JSON.stringify(SESSION_ENVELOPE)) {
    return expectsResponse ? "genuine failure (missing_session_reinitialize): response-expecting POST without a session; the client must re-initialize" : "informational (sessionless notification)";
  }
  return status < 400 ? "dispatched" : `unexpected ${status}`;
}
const diagnostics = async () => {
  const response = await fetch(`${url}/admin/diagnostics`, { signal: AbortSignal.timeout(10000) });
  assert.equal(response.status, 200, "tokenless loopback diagnostics must be readable");
  const json = await response.json();
  assert.ok(json.connection, "admin diagnostics must include the connection block");
  return json;
};
const rpcResult = (payload) => {
  assert.ok(payload && payload.result, `expected a JSON-RPC result, got ${JSON.stringify(payload)?.error ?? payload}`);
  return payload.result;
};

try {
  for (let i = 0; i < 150 && !stderr.includes("HTTP MCP listening"); i++) {
    if (child.exitCode !== null) throw new Error(`fixture server exited: ${stderr}`);
    await delay(100);
  }
  assert(stderr.includes("HTTP MCP listening"), "fixture server not ready");

  // Realistic sessionless arrival mix of a live deployment before any session
  // exists (the observed live mix was ~20% missing-session among arrivals):
  // (a) ChatGPT-style client re-probing GET /mcp after a server restart,
  // (b) tunnel/toolbox health probe traffic against /mcp,
  // (d) repeated GETs from a reconnecting client.
  await getMcp("(a) ChatGPT-style GET re-probe after restart");
  await getMcp("(b) toolbox/health GET probe", "application/json");
  await getMcp("(d) reconnecting client GET retry 1");
  await getMcp("(d) reconnecting client GET retry 2");
  // (c) notification-only POST without a session (client replaying a
  // notification after its session vanished).
  await postMcp("(c) notification-only POST without session", { jsonrpc: "2.0", method: "notifications/initialized" });
  // A POST that expects a response but carries no session is a genuine
  // missing_session_reinitialize failure: the client believes it holds a session.
  const genuine = await postMcp("response-expecting POST (tools/list) without session", { jsonrpc: "2.0", id: "genuine-1", method: "tools/list", params: {} });

  // Client-visible protocol handling must be unchanged and fail-closed.
  assert.equal(genuine.status, 400, "sessionless response-expecting POST must stay rejected with 400");
  assert.deepEqual(genuine.body, SESSION_ENVELOPE);

  // Real initialize + tool flow (raw HTTP so every arrival stays counted).
  const initialized = await postMcp("initialize (valid sessionless initialize)", {
    jsonrpc: "2.0", id: 1, method: "initialize",
    params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "missing-session-diag-fixture", version: "1.0" } }
  });
  assert.equal(initialized.status, 200, "initialize must be admitted");
  session = initialized.sessionHeader;
  assert.ok(session, "initialize must establish a session");
  rpcResult(initialized.body);
  const announced = await postMcp("notifications/initialized (with session)", { jsonrpc: "2.0", method: "notifications/initialized" }, { withSession: true });
  assert.equal(announced.status, 202, "initialized notification must be accepted within the session");
  const toolCall = await postMcp("connection_diagnostics tool call (with session)", { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "connection_diagnostics", arguments: {} } }, { withSession: true });
  assert.equal(toolCall.status, 200);
  const toolView = rpcResult(toolCall.body).structuredContent;
  // (d) a reconnecting client keeps re-probing GET /mcp without a session even
  // while other sessions exist; still protocol-expected, still not a failure.
  await getMcp("(d) post-initialization GET re-probe");

  // 10 HTTP /mcp arrivals from this driver plus one pre-existing MCP-layer
  // request_arrival event that every tool execution records (server.ts
  // registers its own arrival/dispatch per tool call), so the conflated
  // request_arrivals counter ends at 11 under the current semantics.
  const EXPECTED_ARRIVALS = 11;
  for (let i = 0; i < 60; i++) {
    json = await diagnostics();
    connection = json.connection;
    if (connection.request_arrivals >= EXPECTED_ARRIVALS) break;
    await delay(50);
  }
  assert.equal(connection.request_arrivals, EXPECTED_ARRIVALS, "every /mcp arrival must be counted exactly once");

  // Precise corrected classification: five sessionless GET probes (four
  // pre-initialization re-probes plus one post-initialization reconnect
  // attempt) and one notification-only POST are informational; the one
  // response-expecting sessionless POST is the only failure.
  assert.equal(connection.sessionless_arrivals, 6, "exactly the six sessionless-but-expected arrivals are counted informationally");
  assert.deepEqual(connection.sessionless_kinds, { sessionless_get: 5, sessionless_notification: 1 });
  assert.deepEqual(connection.http_failure_reasons, {
    auth_failure: 0, auth_rate_limited: 0, origin_denied: 0, host_denied: 0, admin_local_only: 0,
    missing_session: 0, missing_session_reinitialize: 1, invalid_session: 0, unknown_session: 0, session_expired: 0,
    session_evicted: 0, session_history_exhausted: 0, capacity_rejected: 0,
    malformed_request: 0, payload_too_large: 0, transport_interrupted: 0,
    protocol_rejected: 0, internal_error: 0
  }, "only the response-expecting sessionless POST is a failure; sessionless probes must not land in http_failure_reasons nor leak into protocol_rejected");
  assert.equal(connection.last_http_failure_reason, "missing_session_reinitialize");
  assert.equal(connection.dispatches, 4, "initialize, initialized notification and tool call at HTTP layer plus the tool-layer dispatch");
  assert.equal(connection.completions, 4);
  assert.equal(connection.responses, 10, "only the ten HTTP arrivals produce response events");
  assert.equal(connection.recent_http_failures, 1);
  assert.equal(connection.recent_session_or_transport_failures, 1);
  assert.equal(connection.recent_http_responses, 10);
  assert.equal(connection.active_sessions, 1);
  // Sessionless probes must not degrade a healthy deployment.
  assert.equal(connection.state, "healthy", "sessionless protocol-expected arrivals must not report a healthy deployment as degraded/response_failed");
  for (const field of ["state", "request_arrivals", "dispatches", "completions", "responses", "dispatch_failures", "response_failures", "auth_failures", "http_failure_reasons", "last_http_failure_reason", "active_sessions", "session_capacity_reached", "recent_http_responses", "recent_http_failures", "recent_session_or_transport_failures", "response_evidence"]) {
    assert.ok(field in connection, `additive change must keep the existing connection_diagnostics field: ${field}`);
  }
  assert.equal(connection.response_evidence, "local_http_only_not_client_delivery");

  // The MCP tool surface (what the operator's client reads) must agree. At
  // tool time: 8 earlier HTTP arrivals plus this call's own HTTP arrival and
  // the pre-existing tool-layer request_arrival event.
  assert.equal(toolView.state, "healthy");
  assert.equal(toolView.request_arrivals, 10);
  assert.equal(toolView.http_failure_reasons.missing_session_reinitialize, 1, "the MCP connection_diagnostics tool must show exactly the genuine missing_session_reinitialize failure");
  assert.equal(toolView.http_failure_reasons.protocol_rejected, 0, "sessionless probes must not surface as protocol failures in the tool view");

  console.log("Arrival classification evidence:");
  for (const arrival of arrivals) console.log(`  ${arrival.arrival.padEnd(48)} -> ${arrival.status}  ${arrival.classification} [${arrival.label}]`);
  console.log(`connection_diagnostics: sessionless_arrivals=${connection.sessionless_arrivals} kinds=${JSON.stringify(connection.sessionless_kinds)} missing_session=${connection.http_failure_reasons.missing_session} state=${connection.state}`);
  console.log("Missing-session diagnostics truthfulness passed");
} catch (error) {
  console.error(error);
  console.error(`fixture stderr:\n${stderr}`);
  if (arrivals.length) console.error(`arrivals observed:\n${arrivals.map(a => `  ${JSON.stringify(a)}`).join("\n")}`);
  if (json?.telemetry?.counters) {
    console.error(`telemetry counters:\n${Object.entries(json.telemetry.counters).filter(([k]) => /^(stage|event|status|backend|tool):/.test(k)).map(([k, v]) => `  ${k}=${v}`).join("\n")}`);
  }
  if (json?.telemetry?.recent_events) {
    console.error(`recent events:\n${json.telemetry.recent_events.map(e => `  #${e.sequence} ${e.stage}/${e.status}${e.tool ? " tool=" + e.tool : ""}${e.event ? " event=" + e.event : ""}${e.reason ? " reason=" + e.reason : ""}${e.sessionState ? " sessionState=" + e.sessionState : ""}`).join("\n")}`);
  }
  throw error;
} finally {
  if (child.exitCode === null) child.kill("SIGTERM");
  await Promise.race([exit, delay(8000)]);
  if (child.exitCode === null && child.signalCode === null) {
    child.kill("SIGKILL");
    await exit;
  }
}
