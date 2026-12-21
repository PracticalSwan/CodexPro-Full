// PI-3 MCP protocol conformance matrix (spec 2025-11-25 baseline / 2026-07-28
// stateless evaluation). One deterministic client drives BOTH supported
// transports — local stdio and Streamable HTTP — through the same named
// conformance cases, and every case must pass for the suite to pass:
//   initialize_handshake          protocolVersion + capabilities + serverInfo
//   initialize_negotiation        a future client version is negotiated down,
//                                 never echoed
//   tools_list_discovery          every tool carries name/description/schema
//   tool_invocation               a read-only call returns structured evidence
//   method_not_found              unknown methods answer JSON-RPC -32601
//   invalid_params                malformed arguments fail closed (never
//                                 silently accepted)
//   malformed_json                a broken envelope is answered or the
//                                 transport terminates — never hangs
//   cancellation                  notifications/cancelled is accepted and the
//                                 server stays healthy; observed settlement of
//                                 the cancelled call is printed
//   concurrent_sessions           three parallel HTTP sessions with distinct
//                                 ids all complete discovery + invocation
//   session_recovery              a deleted session answers 404 fail-closed
//                                 and a fresh initialize recovers
//   stdio_lifecycle               closing stdin retires the stdio server
//   unsupported_capabilities      the runtime capability matrix documents what
//                                 this server does NOT support
// Client-specific presentation (tool cards, OpenAI aliases) is optional and
// deliberately not part of the protocol matrix.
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
const results = [];
const record = (transport, caseName, detail = "") => {
  results.push({ transport, caseName, detail });
  console.log(`[conformance] PASS ${caseName} (${transport})${detail ? ` — ${detail}` : ""}`);
};

const freePort = () => new Promise((resolve, reject) => {
  const s = net.createServer();
  s.on("error", reject);
  s.listen(0, "127.0.0.1", () => {
    const p = s.address().port;
    s.close((error) => (error ? reject(error) : resolve(p)));
  });
});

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

// Minimal newline-delimited JSON-RPC client for the stdio transport.
function createStdioClient(root) {
  const child = spawn(process.execPath, ["dist/stdio.js", "--root", root], {
    cwd: process.cwd(), env: baseEnv(root), stdio: ["pipe", "pipe", "pipe"], windowsHide: true
  });
  let buffer = "";
  const pending = new Map();
  let nextId = 1;
  child.stdout.on("data", (chunk) => {
    buffer += String(chunk);
    let index;
    while ((index = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, index).trim();
      buffer = buffer.slice(index + 1);
      if (!line) continue;
      let message;
      try { message = JSON.parse(line); } catch { continue; }
      const waiter = pending.get(message.id);
      if (waiter) { pending.delete(message.id); waiter(message); }
    }
  });
  let stderrTail = "";
  child.stderr.on("data", (chunk) => { stderrTail = (stderrTail + String(chunk)).slice(-2000); });
  const request = (method, params) => new Promise((resolve, reject) => {
    const id = nextId++;
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error(`stdio timeout waiting for ${method}: ${stderrTail}`));
    }, REQUEST_TIMEOUT_MS);
    timer.unref();
    pending.set(id, (message) => { clearTimeout(timer); resolve(message); });
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    lastId = id;
  });
  const notify = (method, params) => {
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n");
  };
  let lastId = 0;
  return { child, request, notify, get lastId() { return lastId; } };
}

// Minimal Streamable HTTP client for the HTTP transport.
function createHttpClient(url) {
  const parseBody = (text) => {
    if (text.startsWith("event:") || text.includes("\nevent:") || (text.includes("data:") && !text.trimStart().startsWith("{"))) {
      const data = text.split(/\r?\n/).filter((line) => line.startsWith("data: ")).at(-1);
      return data ? JSON.parse(data.slice(6)) : null;
    }
    return text ? JSON.parse(text) : null;
  };
  const post = async (payload, sessionId) => {
    const headers = { "Content-Type": "application/json", Accept: "application/json, text/event-stream" };
    if (sessionId) headers["Mcp-Session-Id"] = sessionId;
    const response = await fetch(`${url}/mcp`, { method: "POST", headers, body: JSON.stringify(payload), signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
    const text = await response.text();
    return { status: response.status, body: parseBody(text), raw: text, sessionHeader: response.headers.get("mcp-session-id") };
  };
  return { post };
}

const assertResponseShape = (message, method) => {
  assert.ok(message && (message.result !== undefined || message.error !== undefined), `${method} must answer a JSON-RPC result or error`);
  if (message.error !== undefined) {
    assert.ok(Number.isInteger(message.error.code) && typeof message.error.message === "string", `${method} error must carry code and message`);
  }
};

async function conformanceCase(name, fn) {
  await fn();
}

const main = async () => {
  const compat = await import("../dist/mcpCompat.js");
  const root = await fixtureDir("codexpro-mcp-conformance-");
  await fs.mkdir(`${root}/workspace/inner`, { recursive: true });
  await fs.writeFile(`${root}/workspace/marker.txt`, "conformance fixture\n");

  // The cancellation interceptor must be transparent to the SDK transport.
  const { createCodexProServer, wireToolCancellation } = await import("../dist/server.js");
  const { loadConfig } = await import("../dist/config.js");
  const server = createCodexProServer(loadConfig(["--root", root, "--allow-root", root]));
  const context = { marker: "fixture" };
  const channel = {
    onmessage(message, extra) {
      assert.equal(this, channel);
      assert.equal(extra, context);
      return message;
    }
  };
  wireToolCancellation(server, channel);
  for (const requestId of [1, "1", 0]) {
    const message = { jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId } };
    assert.equal(channel.onmessage(message, context), message);
  }
  await server.close();
  record("protocol", "transport_context", "receiver, context and return value preserved");

  // 12. unsupported capabilities are documented, not silently omitted.
  assert.deepEqual(compat.mcpRuntimeCapabilities(), {
    sdkLine: "v2",
    protocolEra: "2025",
    supportsInputRequired: false,
    supportsTaskExtension: false
  });
  record("protocol", "unsupported_capabilities", "sdkLine v2, protocolEra 2025, no inputRequired, no task extension");

  // ---- stdio transport ----
  const stdio = createStdioClient(root);
  try {
    await conformanceCase("initialize_handshake", async () => {
      const response = await stdio.request("initialize", {
        protocolVersion: "2025-06-18",
        capabilities: {},
        clientInfo: { name: "codexpro-conformance", version: "0.0.0" }
      });
      assertResponseShape(response, "initialize");
      assert.ok(response.result, "initialize must succeed on the baseline version");
      assert.ok(typeof response.result.protocolVersion === "string" && response.result.protocolVersion, "protocolVersion must be a string");
      assert.ok(response.result.capabilities && typeof response.result.capabilities === "object", "capabilities must be announced");
      assert.ok(response.result.serverInfo && typeof response.result.serverInfo.name === "string", "serverInfo must be announced");
      record("stdio", "initialize_handshake", `protocolVersion ${response.result.protocolVersion}, server ${response.result.serverInfo.name}`);
    });

    await conformanceCase("initialize_negotiation", async () => {
      const response = await stdio.request("initialize", {
        protocolVersion: "2099-01-01",
        capabilities: {},
        clientInfo: { name: "codexpro-conformance", version: "0.0.0" }
      });
      assertResponseShape(response, "initialize(negotiation)");
      if (response.result) {
        assert.notEqual(response.result.protocolVersion, "2099-01-01", "a server must not echo an unsupported future version");
        record("stdio", "initialize_negotiation", `negotiated down to ${response.result.protocolVersion}`);
      } else {
        assert.equal(response.error.code, -32600, "rejection of an unsupported version must be a protocol error");
        record("stdio", "initialize_negotiation", `rejected with ${response.error.code}`);
      }
    });

    await conformanceCase("tools_list_discovery", async () => {
      const response = await stdio.request("tools/list", {});
      assert.ok(Array.isArray(response.result?.tools) && response.result.tools.length >= 20, "the safe-profile tool surface must be discoverable");
      for (const tool of response.result.tools) {
        assert.ok(typeof tool.name === "string" && tool.name, "every tool needs a name");
        assert.ok(typeof tool.description === "string" && tool.description, `tool ${tool.name} needs a description`);
        assert.ok(tool.inputSchema && typeof tool.inputSchema === "object", `tool ${tool.name} needs an input schema`);
      }
      record("stdio", "tools_list_discovery", `${response.result.tools.length} tools`);
    });

    await conformanceCase("tool_invocation", async () => {
      const response = await stdio.request("tools/call", { name: "server_config", arguments: {} });
      assert.ok(response.result && response.result.isError !== true, "server_config must succeed");
      assert.ok(response.result.structuredContent && typeof response.result.structuredContent === "object", "server_config must return structured evidence");
      record("stdio", "tool_invocation", "server_config structured result");
    });

    await conformanceCase("method_not_found", async () => {
      const response = await stdio.request("resources/x-unknown-method", {});
      assert.ok(response.error, "unknown methods must be errors");
      assert.equal(response.error.code, -32601, "unknown method must answer -32601");
      record("stdio", "method_not_found", "-32601");
    });

    await conformanceCase("invalid_params", async () => {
      // A strict-schema tool (read requires a string path) must refuse
      // malformed arguments; schema-permissive tools legitimately accept
      // extra keys, so the negative case uses a declared-type argument.
      const response = await stdio.request("tools/call", { name: "read", arguments: { path: 12345 } });
      const failedClosed = (response.error !== undefined) || response.result?.isError === true;
      assert.ok(failedClosed, "malformed tool arguments must fail closed, never silently succeed");
      assert.ok(!(response.result && response.result.structuredContent && !response.result.isError), "malformed arguments must not return a successful structured result");
      record("stdio", "invalid_params", response.error ? `code ${response.error.code}` : "isError result");
    });

    await conformanceCase("cancellation", async () => {
      // The MCP contract lets a server answer a cancelled request or not, so
      // the client-visible settlement proves nothing. The verifiable truth is
      // server-side: the running child must terminate by signal (recorded in
      // its durable receipt) well before the command's own 20 s timeout — a
      // server that ignores notifications/cancelled never produces it.
      const callStarted = Date.now();
      const callPromise = stdio.request("tools/call", { name: "bash", arguments: { command: "sleep 20", timeout_ms: 30000 } });
      callPromise.catch(() => { /* a cancelled request may or may not answer */ });
      await delay(300);
      stdio.notify("notifications/cancelled", { requestId: stdio.lastId, reason: "conformance cancellation" });
      const receiptDeadline = Date.now() + 10000;
      let receiptFile = null;
      const walk = (dir) => {
        for (const entry of fsSync.readdirSync(dir, { withFileTypes: true })) {
          const p = path.join(dir, entry.name);
          if (entry.isDirectory()) walk(p);
          else if (receiptFile === null) {
            let text = "";
            try { text = fsSync.readFileSync(p, "utf8"); } catch { continue; }
            if (text.includes('"terminationReason":"cancelled"')) receiptFile = p;
          }
        }
      };
      while (Date.now() < receiptDeadline && receiptFile === null) {
        await delay(250);
        walk(path.join(root, "operation"));
      }
      assert.ok(receiptFile, `a cancelled bash command must record a cancelled termination within 10 s`);
      const healthy = await stdio.request("tools/list", {});
      assert.ok(Array.isArray(healthy.result?.tools), "server stays healthy after cancellation traffic");
      record("stdio", "cancellation", `child terminated with a cancelled receipt after ${Date.now() - callStarted}ms (receipt ${path.basename(receiptFile)}); the cancelled request itself is answered per host policy`);
    });
  } finally {
    stdio.child.stdin.end();
    const stdioExit = Promise.race([once(stdio.child, "exit"), delay(8000).then(() => null)]);
    const exited = await stdioExit;
    assert.ok(exited, "stdio server must retire when its transport closes");
    record("stdio", "stdio_lifecycle", exited[0] !== null ? `exit ${exited[0]} after stdin close` : `signal ${exited[1]} after stdin close`);
  }

  // ---- Streamable HTTP transport ----
  const port = await freePort();
  const httpChild = spawn(process.execPath, ["dist/http.js"], {
    cwd: process.cwd(), env: baseEnv(root, { CODEXPRO_PORT: String(port) }), stdio: ["ignore", "pipe", "pipe"], windowsHide: true
  });
  let httpStderr = "";
  httpChild.stderr.on("data", (c) => { httpStderr = (httpStderr + String(c)).slice(-4000); });
  const httpExit = once(httpChild, "exit");
  try {
    const url = `http://127.0.0.1:${port}`;
    let announced = false;
    for (let i = 0; i < 150 && !announced; i++) {
      announced = /HTTP MCP listening on /.test(httpStderr);
      if (!announced) await delay(100);
    }
    assert.ok(announced, `the HTTP server must start and announce its listener: ${httpStderr}`);
    const client = createHttpClient(url);

    const initialize = async (clientApi, version = "2025-06-18") => {
      const response = await clientApi.post({
        jsonrpc: "2.0", id: 1, method: "initialize",
        params: { protocolVersion: version, capabilities: {}, clientInfo: { name: "codexpro-conformance", version: "0.0.0" } }
      });
      assert.equal(response.status, 200, `initialize must succeed: ${response.raw.slice(0, 200)}`);
      assert.ok(response.body?.result, "initialize must return a result");
      assert.ok(typeof response.body.result.protocolVersion === "string", "protocolVersion must be a string");
      const session = response.sessionHeader;
      assert.ok(session, "Streamable HTTP must mint a session id");
      const initialized = await clientApi.post({ jsonrpc: "2.0", method: "notifications/initialized" }, session);
      assert.ok([202, 200].includes(initialized.status), `initialized notification must be accepted, got ${initialized.status}`);
      return { session, protocolVersion: response.body.result.protocolVersion };
    };

    let session = null;
    await conformanceCase("initialize_handshake", async () => {
      const established = await initialize(client);
      session = established.session;
      record("http", "initialize_handshake", `protocolVersion ${established.protocolVersion}, session minted`);
    });

    await conformanceCase("tools_list_discovery", async () => {
      const response = await client.post({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }, session);
      assert.equal(response.status, 200, "tools/list must succeed");
      assert.ok(Array.isArray(response.body.result?.tools) && response.body.result.tools.length >= 20, "the tool surface must be discoverable over HTTP");
      for (const tool of response.body.result.tools) {
        assert.ok(typeof tool.name === "string" && tool.name && tool.inputSchema && typeof tool.inputSchema === "object", `HTTP tool ${tool.name} needs name and schema`);
      }
      record("http", "tools_list_discovery", `${response.body.result.tools.length} tools`);
    });

    await conformanceCase("tool_invocation", async () => {
      const response = await client.post({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "server_config", arguments: {} } }, session);
      assert.equal(response.status, 200, "tools/call must succeed");
      assert.ok(response.body.result && response.body.result.isError !== true, "server_config must succeed over HTTP");
      assert.ok(response.body.result.structuredContent, "server_config must return structured evidence");
      record("http", "tool_invocation", "server_config structured result");
    });

    await conformanceCase("method_not_found", async () => {
      const response = await client.post({ jsonrpc: "2.0", id: 4, method: "resources/x-unknown-method", params: {} }, session);
      assert.ok(response.body?.error, "unknown methods must be errors over HTTP");
      assert.equal(response.body.error.code, -32601, "unknown method must answer -32601");
      record("http", "method_not_found", "-32601");
    });

    await conformanceCase("invalid_params", async () => {
      const response = await client.post({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "read", arguments: { path: 12345 } } }, session);
      const failedClosed = response.body?.error !== undefined || response.body?.result?.isError === true;
      assert.ok(failedClosed, "malformed tool arguments must fail closed over HTTP");
      record("http", "invalid_params", response.body?.error ? `code ${response.body.error.code}` : "isError result");
    });

    await conformanceCase("cancellation_accepted", async () => {
      const response = await client.post({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 999999 } }, session);
      assert.ok([202, 200].includes(response.status), `a cancellation notification must be accepted on a live session, got ${response.status}`);
      const healthy = await client.post({ jsonrpc: "2.0", id: 6, method: "tools/list", params: {} }, session);
      assert.equal(healthy.status, 200, "server stays healthy after cancellation traffic");
      record("http", "cancellation_accepted", "notifications/cancelled accepted; server healthy");
    });

    await conformanceCase("malformed_json", async () => {
      const httpResponse = await fetch(`${url}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
        body: "{definitely not json",
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
      });
      assert.ok([400, 413].includes(httpResponse.status), `a broken envelope must be answered fail-closed, got ${httpResponse.status}`);
      const body = await httpResponse.json().catch(() => null);
      assert.ok(body && body.error && [-32700, -32000, -32600].includes(body.error.code), `the parse failure must carry a JSON-RPC error code: ${JSON.stringify(body)}`);
      record("http", "malformed_json", `status ${httpResponse.status}, code ${body.error.code}`);
    });

    await conformanceCase("concurrent_sessions", async () => {
      const sessions = await Promise.all([initialize(client), initialize(client), initialize(client)]);
      const ids = new Set(sessions.map((entry) => entry.session));
      assert.equal(ids.size, 3, "concurrent sessions must be independent");
      const calls = await Promise.all(sessions.map((entry) => client.post(
        { jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "server_config", arguments: {} } },
        entry.session
      )));
      for (const response of calls) {
        assert.equal(response.status, 200, "each concurrent session must complete its invocation");
        assert.ok(response.body.result?.structuredContent, "each concurrent invocation returns structured evidence");
      }
      record("http", "concurrent_sessions", "3 parallel sessions completed discovery+invocation");
    });

    await conformanceCase("cancellation", async () => {
      // Streamable HTTP proof, mirroring the stdio case: the verifiable truth
      // is server-side — the running child must terminate and its durable
      // receipt must record the cancelled termination. A client that never
      // delivers notifications/cancelled (as observed for the ChatGPT tunnel)
      // gets none of this; the command runs to completion with a truthful
      // receipt instead.
      const caseStartedMs = Date.now();
      const callStarted = Date.now();
      const callPromise = client.post({ jsonrpc: "2.0", id: 91, method: "tools/call", params: { name: "bash", arguments: { command: "sleep 20", timeout_ms: 30000 } } }, session);
      callPromise.catch(() => { /* a cancelled request may or may not answer */ });
      await delay(300);
      const cancelled = await client.post({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 91, reason: "conformance cancellation" } }, session);
      assert.ok([202, 200].includes(cancelled.status), `the cancellation notification must be accepted on HTTP, got ${cancelled.status}`);
      const receiptDeadline = Date.now() + 10000;
      let receiptFile = null;
      const walk = (dir) => {
        for (const entry of fsSync.readdirSync(dir, { withFileTypes: true })) {
          const p = path.join(dir, entry.name);
          if (entry.isDirectory()) walk(p);
          else if (receiptFile === null && fsSync.statSync(p).mtimeMs > caseStartedMs - 1000) {
            let text = "";
            try { text = fsSync.readFileSync(p, "utf8"); } catch { continue; }
            if (/"terminationReason":\s*"cancelled"/.test(text)) receiptFile = p;
          }
        }
      };
      while (Date.now() < receiptDeadline && receiptFile === null) {
        await delay(250);
        walk(path.join(root, "operation"));
      }
      assert.ok(receiptFile, `a cancelled HTTP bash command must record a cancelled termination within 10 s (trace: ${httpStderr.split("\n").filter(l => l.includes("trace-cancel")).join(" | ") || "none"})`);
      const healthy = await client.post({ jsonrpc: "2.0", id: 9, method: "tools/list", params: {} }, session);
      assert.equal(healthy.status, 200, "server stays healthy after cancellation traffic");
      record("http", "cancellation", `child terminated with a cancelled receipt after ${Date.now() - callStarted}ms (receipt ${path.basename(receiptFile)})`);
    });

    await conformanceCase("session_recovery", async () => {
      const { session } = await initialize(client);
      const deleted = await fetch(`${url}/mcp`, { method: "DELETE", headers: { "Mcp-Session-Id": session }, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
      assert.ok([200, 204].includes(deleted.status), `DELETE must retire the session, got ${deleted.status}`);
      const stale = await client.post({ jsonrpc: "2.0", id: 8, method: "tools/list", params: {} }, session);
      assert.equal(stale.status, 404, "a retired session must answer 404 fail-closed");
      assert.ok(stale.body?.error, "the stale session error must be a JSON-RPC envelope");
      const recovered = await initialize(client);
      assert.notEqual(recovered.session, session, "a fresh initialize must recover with a new session");
      record("http", "session_recovery", "404 on the retired session, fresh session minted");
    });
  } finally {
    httpChild.kill("SIGTERM");
    const outcome = await Promise.race([httpExit, delay(8000).then(() => null)]);
    assert.ok(outcome, "the HTTP server must retire on SIGTERM (identity-safe shutdown bounds it)");
  }

  console.log(`[conformance] matrix complete: ${results.length} cases passed across protocol/stdio/http`);
};

main().then(() => {
  console.log("mcp conformance smoke passed");
}).catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
