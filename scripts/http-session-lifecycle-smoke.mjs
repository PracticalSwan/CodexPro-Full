// Isolated HTTP lifecycle fixture. Pass an installed http.js path for baseline reproduction.
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import net from "node:net";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { setTimeout as delay } from "node:timers/promises";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { createScratch, removeScratch } from "../dist/scratchSafety.js";
const scratch = await createScratch();
const root = scratch.root;
const workspace = path.join(root, "workspace");
await fs.mkdir(workspace);
const port = await new Promise((resolve, reject) => {
  const s=net.createServer(); s.on("error",reject);
  s.listen(0,"127.0.0.1",()=>{const p=s.address().port;s.close(e=>e?reject(e):resolve(p));});
});
const credential = randomBytes(32).toString("hex");
const env = Object.fromEntries(Object.entries(process.env).filter(([k])=>!/^CODEXPRO_|^CODEBASE_BRIDGE_|^CODEX_HOME$/i.test(k)));
Object.assign(env,{CODEXPRO_HOME:path.join(root,"home"),CODEXPRO_ROOT:workspace,CODEXPRO_HOST:"127.0.0.1",CODEXPRO_PORT:String(port),
  CODEXPRO_HTTP_TOKEN:credential,CODEXPRO_TUNNEL_MCP_TOKEN:randomBytes(32).toString("hex"),CODEXPRO_MCP_ALLOW_QUERY_TOKEN:"0",CODEXPRO_MAX_HTTP_SESSIONS:"1",
  CODEXPRO_TUNNEL:"openai",CODEXPRO_MAX_READ_BYTES:"2000000",
  CODEXPRO_HTTP_SESSION_TTL_MS:"60000",CODEXPRO_BASH_MODE:"full",CODEXPRO_WRITE_MODE:"workspace",
  CODEXPRO_TOOL_MODE:"full",CODEXPRO_CODEX_SESSIONS:"off",CODEX_HOME:path.join(root,"codex"),
  CODEXPRO_CODEX_DIR:path.join(root,"codex")});
for(const dir of ["OPERATION","CHECKPOINT","ACTIVITY","TRUST","JOB","GOAL","BATCH"]) env["CODEXPRO_"+dir+"_DIR"]=path.join(root,dir.toLowerCase());
const entry=path.resolve(process.argv[2]||"dist/http.js");
const child=spawn(process.execPath,[entry],{cwd:workspace,env,stdio:["ignore","pipe","pipe"],windowsHide:true});
let stderr="";
child.stderr.on("data",c=>{stderr=(stderr+String(c)).slice(-8000);});
child.stdout.resume();
const exit=once(child,"exit");
const url="http://127.0.0.1:"+port;
const headers={Authorization:"Bearer "+credential,Accept:"application/json, text/event-stream","Content-Type":"application/json"};
const post=(body,session,extra={})=>fetch(url+"/mcp",{method:"POST",headers:{...headers,...(session?{"Mcp-Session-Id":session}:{}),...extra},body:JSON.stringify(body),signal:AbortSignal.timeout(10000)});
const init=()=>post({jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-03-26",capabilities:{},clientInfo:{name:"session-capacity-fixture",version:"1.0"}}});
const list=session=>post({jsonrpc:"2.0",id:randomUUID(),method:"tools/list",params:{}},session);
const diagnostics=async()=>{const r=await fetch(url+"/admin/diagnostics",{headers});assert.equal(r.status,200);return (await r.json()).connection;};
let client;
try{
  for(let i=0;i<150&&!stderr.includes("HTTP MCP listening");i++){if(child.exitCode!==null)throw Error("fixture server exited");await delay(100);}
  assert(stderr.includes("HTTP MCP listening"),"fixture server not ready");
  const blank=await post({jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-03-26",capabilities:{},clientInfo:{name:"blank-fixture",version:"1.0"}}},undefined,{"Mcp-Session-Id":""});assert.equal(blank.status,400);await blank.text();
  const missing=await list();assert.equal(missing.status,400);await missing.text();
  const unknown=await list(randomUUID());assert.equal(unknown.status,404);await unknown.text();
  const wrongOrigin=await post({jsonrpc:"2.0",method:"tools/list"},undefined,{Origin:"https://not-authorized.invalid"});assert.equal(wrongOrigin.status,403);await wrongOrigin.text();
  const unauthorized=await post({jsonrpc:"2.0",method:"tools/list"},undefined,{Authorization:"Bearer invalid"});assert.equal(unauthorized.status,401);await unauthorized.text();
  const transport=new StreamableHTTPClientTransport(new URL(url+"/mcp"),{requestInit:{headers:{Authorization:"Bearer "+credential}}});
  client=new Client({name:"active-request-fixture",version:"1.0"});
  await client.connect(transport);
  const id=transport.sessionId;assert(id);
  // Exercise isolation with disposable local and tunnel credentials only.
  const otherHeaders={...headers,Authorization:"Bearer "+env.CODEXPRO_TUNNEL_MCP_TOKEN,"Mcp-Session-Id":id};
  for(const method of ["POST","GET","DELETE"]){
    const response=await fetch(url+"/mcp",{method,headers:otherHeaders,
      body:method==="POST"?JSON.stringify({jsonrpc:"2.0",id:randomUUID(),method:"ping"}):undefined,
      signal:AbortSignal.timeout(5000)});
    assert.equal(response.status,404,method+" must respect the session credential class");
    await response.text();
  }
  // D-045: the admin write surface stays local-credential only. A tunnel-class
  // settings save would otherwise persist the local bearer token to protected
  // storage; a 403 closes that path without restricting delegated tool use.
  const tunnelProfileWrite=await fetch(url+"/admin/profile",{method:"POST",headers:{...otherHeaders,"Content-Type":"application/json"},
    body:JSON.stringify({}),signal:AbortSignal.timeout(5000)});
  assert.equal(tunnelProfileWrite.status,403,"tunnel-class admin writes must be refused");
  const tunnelProfileBody=await tunnelProfileWrite.json();
  assert.equal(tunnelProfileBody.error&&tunnelProfileBody.error.code,"admin_local_only");
  const localProfileRead=await fetch(url+"/admin/profile",{method:"GET",headers,signal:AbortSignal.timeout(5000)});
  assert.equal(localProfileRead.status,200,"local-class admin reads must stay allowed");
  await localProfileRead.text();
  // Verify both native image bytes and explicit compact evidence over actual HTTP MCP.
  const pixel = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGPQaLoDAAJcAYcx120PAAAAAElFTkSuQmCC", "base64");
  await fs.writeFile(path.join(workspace, "pixel.png"), pixel);
  const viewed = await client.callTool({name:"view_image",arguments:{path:"pixel.png"}});
  const native = viewed.content.find(item=>item.type==="image");
  assert.equal(native?.mimeType,"image/png");
  assert.deepEqual(Buffer.from(native.data,"base64"),pixel);
  const fixture = "synthetic payload ".repeat(300);
  await fs.writeFile(path.join(workspace,"payload.txt"),fixture);
  const args = {items:[{path:"payload.txt"}],max_total_bytes:20000};
  const legacy = await client.callTool({name:"read_many",arguments:args});
  const compact = await client.callTool({name:"read_many",arguments:{...args,result_format:"compact"}});
  assert.deepEqual(compact.structuredContent.items,legacy.structuredContent.items);
  assert(Buffer.byteLength(JSON.stringify(compact)) < Buffer.byteLength(JSON.stringify(legacy)) * 0.75);
  // Escaped control characters expand in both structured and legacy JSON;
  // measure the actual result, not just the file byte budget.
  await fs.writeFile(path.join(workspace,"escaping.txt"),"\u0001".repeat(1000000));
  const largeArgs={items:[{path:"escaping.txt"}],max_total_bytes:2000000};
  const oversized=await client.callTool({name:"read_many",arguments:largeArgs});
  assert.equal(oversized.isError,true);assert.equal(oversized.structuredContent.response_budget_exceeded,true);
  assert(oversized.structuredContent.serialized_result_bytes>9*1024*1024);
  const compactLarge=await client.callTool({name:"read_many",arguments:{...largeArgs,result_format:"compact"}});
  assert.notEqual(compactLarge.isError,true);assert.equal(compactLarge.structuredContent.items[0].bytes,1000000);assert.equal(compactLarge.structuredContent.items[0].text.slice(4),"\u0001".repeat(1000000));
  assert(Buffer.byteLength(JSON.stringify(compactLarge))<=9*1024*1024);

  const active=client.callTool({name:"bash",arguments:{command:"node -e \"require('node:fs').writeFileSync('active.marker','ready'); setTimeout(()=>console.log('finished'),3500)\""}});
  active.catch(()=>{});
  for(let i=0;i<100;i++){if(await fs.stat(path.join(workspace,"active.marker")).catch(()=>null))break;await delay(50);}
  assert(await fs.stat(path.join(workspace,"active.marker")).catch(()=>null),"active request marker missing");
  const rejected=await Promise.all([init(),init(),init()]);
  for (const response of rejected) {
    await response.text();
    assert.equal(response.status,503,"capacity must reject rather than evict an active request");
  }
  const busyCapacity=await diagnostics();
  assert.equal(busyCapacity.active_sessions,1);
  assert.equal(busyCapacity.busy_sessions,1);
  assert.equal(busyCapacity.idle_sessions,0);
  assert.equal(busyCapacity.session_capacity_blocked,true);
  assert.equal(busyCapacity.pending_initializations,0);
  assert.equal(busyCapacity.http_session_ttl_ms,60000);
  assert.equal(busyCapacity.oldest_idle_session_ms,null,"a fully busy capacity state has no idle session to age");
  const done=await active;assert.equal(done.isError,undefined);assert.match(JSON.stringify(done.structuredContent),/finished/);
  // Abrupt response loss must be recorded without silently retrying the mutation.
  const controller = new AbortController();
  const disconnected = fetch(url+"/mcp", {
    method:"POST", headers:{...headers,"Mcp-Session-Id":id,"MCP-Protocol-Version":"2025-03-26"},
    body:JSON.stringify({jsonrpc:"2.0",id:91,method:"tools/call",params:{name:"bash",arguments:{command:"node -e \"require('node:fs').appendFileSync('disconnect.marker','started;'); const gate=setInterval(()=>{if(require('node:fs').existsSync('release.marker')){clearInterval(gate);require('node:fs').appendFileSync('disconnect.marker','finished;')}},50);setTimeout(()=>{clearInterval(gate)},90000).unref()\""}}}),
    signal:controller.signal
  }).then(response=>response.text()).catch(()=>null);
  for(let i=0;i<100;i++){if(await fs.stat(path.join(workspace,"disconnect.marker")).catch(()=>null))break;await delay(50);}
  assert(await fs.stat(path.join(workspace,"disconnect.marker")).catch(()=>null),"disconnect mutation marker missing");
  const duplicate = await post({jsonrpc:"2.0",id:91,method:"tools/call",params:{name:"bash",arguments:{command:"node -e \"require('node:fs').writeFileSync('duplicate.marker','unexpected')\""}}},id);
  await duplicate.text();
  assert.equal(await fs.stat(path.join(workspace,"duplicate.marker")).catch(()=>null),null,"duplicate in-flight request ID executed a second mutation");
  assert.equal(duplicate.status,400,"duplicate request ID must be rejected");
  controller.abort();
  await disconnected;
  let disconnectedEvidence;
  for(let i=0;i<100;i++){
    disconnectedEvidence=await diagnostics();
    if(disconnectedEvidence.http_failure_reasons?.transport_interrupted>=1)break;
    await delay(50);
  }
  assert(disconnectedEvidence.http_failure_reasons?.transport_interrupted>=1,"aborted POST must have a sanitized interruption reason");
  const duringDisconnect=await init();await duringDisconnect.text();
  assert.equal(duringDisconnect.status,503,"disconnected but executing tool must pin its session");
  const activeDelete=await fetch(url+"/mcp",{method:"DELETE",headers:{...headers,"Mcp-Session-Id":id,"MCP-Protocol-Version":"2025-03-26"}});
  const deleteBody=await activeDelete.text();
  assert.equal(activeDelete.status,405,"active session deletion must not remove the executing session");
  assert.match(deleteBody,/active|execution/i);
  const afterDelete=await init();await afterDelete.text();assert.equal(afterDelete.status,503,"active DELETE must not release capacity");
  await fs.writeFile(path.join(workspace,"release.marker"),"release");
  for(let i=0;i<100;i++){
    if((await fs.readFile(path.join(workspace,"disconnect.marker"),"utf8"))==="started;finished;")break;
    await delay(50);
  }
  assert.equal(await fs.readFile(path.join(workspace,"disconnect.marker"),"utf8"),"started;finished;","lost response did not cause duplicate execution");
  // Explicit cancellation is exercised AFTER the controlled completion: a
  // cancelled in-flight mutation now terminates its child (the conformance
  // matrix proves that via the durable receipt), so cancelling mid-run here
  // would contradict the lost-response contract this block asserts — the
  // mutation with a lost response must complete and be recorded, never killed.
  const lateCancelled=await post({jsonrpc:"2.0",method:"notifications/cancelled",params:{requestId:91,reason:"fixture cancellation"}},id);await lateCancelled.text();
  assert.equal(lateCancelled.status,202,"explicit cancellation notification must be accepted");
  const replayed=await post({jsonrpc:"2.0",id:91,method:"tools/list",params:{}},id);await replayed.text();assert.equal(replayed.status,400,"completed/disconnected request ID cannot be reused");
  let next;
  for(let i=0;i<100;i++){
    next=await init();
    if(next.status===200)break;
    assert.equal(next.status,503);await next.text();await delay(50);
  }
  assert.equal(next.status,200);const nextId=next.headers.get("mcp-session-id");assert(nextId);await next.text();
  const evicted=await list(id);assert.equal(evicted.status,404);await evicted.text();
  const malformed=await list("invalid-session");assert.equal(malformed.status,400);await malformed.text();
  const evidence=await diagnostics();
  assert.equal(evidence.response_failures>=7,true);
  for(const reason of ["missing_session_reinitialize","unknown_session","origin_denied","auth_failure","capacity_rejected","session_evicted","invalid_session"]) assert(evidence.http_failure_reasons?.[reason]>=1,"missing reason: "+reason);
  assert.equal(evidence.last_http_failure_reason,"invalid_session");
  const good=await list(nextId);assert.equal(good.status,200);await good.text();
  const pressure=await diagnostics();
  assert.equal(pressure.state,"degraded");
  assert.equal(pressure.session_capacity,1);
  assert.equal(pressure.session_capacity_reached,true);
  assert.equal(pressure.busy_sessions+pressure.idle_sessions,pressure.active_sessions);
  assert.equal(pressure.session_initializations,2);
  assert.equal(pressure.session_retirements.evicted,1);
  assert(pressure.recent_session_or_transport_failures>=3);
  assert.equal(pressure.response_evidence,"local_http_only_not_client_delivery");
  for(let i=0;i<32;i++){const response=await list(nextId);assert.equal(response.status,200);await response.text();}
  // A consumed HTTP response can reach the client before the server's
  // finish callback records it. Wait for the bounded telemetry sample, not
  // a fixed delay or a weaker health expectation.
  let recoveredHealth;
  // Slow hosted runners (macos-15-intel) can lag or reorder the server's
  // finish-callback recording; late-recorded stale-session probes can trail
  // the healthy tail traffic. Converged means healthy with every recent
  // failure weighed as expected churn — the same churn-only healthy verdict
  // the connection diagnostics reports for expected client lifecycle.
  for (let attempt = 0; attempt < 300; attempt++) {
    recoveredHealth = await diagnostics();
    if (recoveredHealth.state === "healthy" && recoveredHealth.recent_session_or_transport_failures === recoveredHealth.recent_expected_session_churn) break;
    await delay(100);
  }
  assert.equal(recoveredHealth.state, "healthy", JSON.stringify(recoveredHealth));
  assert.equal(recoveredHealth.recent_session_or_transport_failures, recoveredHealth.recent_expected_session_churn);
  // A newest recorded failure that is only expected churn must not pin the
  // verdict to response_failed: fire one stale probe against the evicted
  // session as the deliberate tail event and require healthy again.
  const staleProbe=await list(id);assert.equal(staleProbe.status,404);await staleProbe.text();
  let churnTail;
  for (let attempt = 0; attempt < 300; attempt++) {
    churnTail = await diagnostics();
    if (churnTail.state === "healthy" && churnTail.last_http_failure_reason === "session_evicted") break;
    await delay(100);
  }
  assert.equal(churnTail.state, "healthy", JSON.stringify(churnTail));
  assert.equal(churnTail.last_http_failure_reason, "session_evicted");
  assert.equal(churnTail.recent_session_or_transport_failures, churnTail.recent_expected_session_churn);
  assert.equal(recoveredHealth.busy_sessions,0);
  assert.equal(recoveredHealth.idle_sessions,1);
  assert.equal(recoveredHealth.session_capacity_blocked,false);
  assert.equal(recoveredHealth.http_session_ttl_ms,60000);
  assert.equal(typeof recoveredHealth.oldest_idle_session_ms,"number");
  assert(recoveredHealth.oldest_idle_session_ms>=0&&recoveredHealth.oldest_idle_session_ms<60000,"the retained idle session must read as inside its TTL window");
  // A transport-level rejection happens before dispatch; its admitted request
  // IDs must be released instead of burning the session history.
  const batchIds=Array.from({length:101},(_,i)=>5000+i);
  const oversizedBatch=await post(batchIds.map(id=>({jsonrpc:"2.0",id,method:"ping",params:{}})),nextId);
  await oversizedBatch.text();
  assert.equal(oversizedBatch.status,400,"an oversized batch must be rejected at transport level");
  const releasedId=await post({jsonrpc:"2.0",id:5000,method:"ping",params:{}},nextId);
  await releasedId.text();
  assert.equal(releasedId.status,200,"a transport-rejected request ID must be admitted again");
  const batchHistory=await diagnostics();
  assert(batchHistory.http_failure_reasons?.protocol_rejected>=1,"transport rejection must keep its sanitized reason");
  if(process.argv.includes("--expiry")){
    await delay(61_100);
    const expired=await list(nextId);assert.equal(expired.status,404);await expired.text();
    const expiredEvidence=await diagnostics();
    assert(expiredEvidence.http_failure_reasons?.session_expired>=1);
    assert(expiredEvidence.session_retirements.expired>=1);
    assert.equal(expiredEvidence.oldest_idle_session_ms,null,"no idle session remains after the TTL expiry");
    const reconnect=await init();assert.equal(reconnect.status,200);await reconnect.text();
  }
  if(process.argv.includes("--history")){
    const rpc=async(response)=>{
      const body=await response.text();
      assert.equal(response.status,200,body.slice(0,500));
      const payload=response.headers.get("content-type")?.includes("text/event-stream")
        ? JSON.parse(body.split(/\r?\n/).filter(line=>line.startsWith("data: ")).at(-1).slice(6))
        : JSON.parse(body);
      assert.equal(payload.error,undefined,JSON.stringify(payload.error));
      return payload.result;
    };
    const initialized=await init();
    const exhaustedId=initialized.headers.get("mcp-session-id");assert(exhaustedId);await rpc(initialized);
    const announce=await post({jsonrpc:"2.0",method:"notifications/initialized"},exhaustedId);assert.equal(announce.status,202);await announce.text();
    const call=(session,requestId,name,args)=>post({jsonrpc:"2.0",id:requestId,method:"tools/call",params:{name,arguments:args}},session);
    const opened=await rpc(await call(exhaustedId,2,"open_workspace",{root:workspace,include_tree:false}));
    const workspaceId=opened.structuredContent.workspace_id;assert(workspaceId);
    const began=Date.now();
    for(let base=3;base<=4095;base+=32){
      await Promise.all(Array.from({length:Math.min(32,4096-base)},(_,i)=>base+i).map(async requestId=>{
        await rpc(await post({jsonrpc:"2.0",id:requestId,method:"ping",params:{}},exhaustedId));
      }));
    }
    console.log("4095 admitted IDs including initialization and explicit workspace; elapsed ms",Date.now()-began);
    const mutationArgs={workspace_id:workspaceId,idempotency_key:"history-turnover-fixture",command:"node -e \"require('node:fs').appendFileSync('history.marker','started;');const gate=setInterval(()=>{if(require('node:fs').existsSync('history-release.marker')){clearInterval(gate);require('node:fs').appendFileSync('history.marker','finished;')}},30);setTimeout(()=>clearInterval(gate),8000).unref()\""};
    const mutation=call(exhaustedId,4096,"bash",mutationArgs).then(rpc);
    mutation.catch(()=>{});
    for(let i=0;i<100&&!await fs.stat(path.join(workspace,"history.marker")).catch(()=>null);i++)await delay(50);
    assert.equal(await fs.readFile(path.join(workspace,"history.marker"),"utf8"),"started;");
    const overflow=await Promise.all([4097,4098,4099].map(requestId=>call(exhaustedId,requestId,"bash",{workspace_id:workspaceId,command:"node -e \"require('node:fs').writeFileSync('history-overflow.marker','unexpected')\""})));
    for(const response of overflow){assert.equal(response.status,503);assert.match(await response.text(),/not dispatched/);}
    const cancel=await post({jsonrpc:"2.0",method:"notifications/cancelled",params:{requestId:3,reason:"completed fixture ping"}},exhaustedId);
    assert.equal(cancel.status,202);await cancel.text();
    const busyDelete=await fetch(url+"/mcp",{method:"DELETE",headers:{...headers,"Mcp-Session-Id":exhaustedId,"MCP-Protocol-Version":"2025-03-26"}});
    assert.equal(busyDelete.status,405);await busyDelete.text();
    const busyInit=await init();assert.equal(busyInit.status,503);await busyInit.text();
    await fs.writeFile(path.join(workspace,"history-release.marker"),"release");
    const original=await mutation;assert.equal(original.structuredContent.operation.state,"completed");
    const operationId=original.structuredContent.operation.id;
    let retired=false;
    for(let i=0;i<100;i++){
      const response=await list(exhaustedId);const body=await response.text();
      if(response.status===404){assert.match(body,/history exhausted/);retired=true;break;}
      assert.equal(response.status,503);await delay(50);
    }
    assert(retired,"exhausted idle session did not retire");
    assert.equal(await fs.stat(path.join(workspace,"history-overflow.marker")).catch(()=>null),null,"over-limit mutation executed");
    const replacement=await init();const replacementId=replacement.headers.get("mcp-session-id");assert(replacementId&&replacementId!==exhaustedId);await rpc(replacement);
    const announceNew=await post({jsonrpc:"2.0",method:"notifications/initialized"},replacementId);assert.equal(announceNew.status,202);await announceNew.text();
    const reopened=await rpc(await call(replacementId,2,"open_workspace",{root:workspace,include_tree:false}));assert.equal(reopened.structuredContent.workspace_id,workspaceId);
    const recovered=await rpc(await call(replacementId,3,"operation_status",{workspace_id:workspaceId,operation_id:operationId}));assert.equal(recovered.structuredContent.operation.state,"completed");
    const replay=await rpc(await call(replacementId,4,"bash",mutationArgs));assert.equal(replay.structuredContent.replayed,true);assert.equal(replay.structuredContent.operation.id,operationId);
    assert.equal(await fs.readFile(path.join(workspace,"history.marker"),"utf8"),"started;finished;","turnover repeated a mutation");
    const conflicting=await rpc(await call(replacementId,5,"bash",{...mutationArgs,command:"node -e \"console.log('different')\""}));assert.equal(conflicting.isError,true);
    const idleDelete=await fetch(url+"/mcp",{method:"DELETE",headers:{...headers,"Mcp-Session-Id":replacementId,"MCP-Protocol-Version":"2025-03-26"}});assert.equal(idleDelete.status,200);await idleDelete.text();
    const deleted=await list(replacementId);assert.equal(deleted.status,404);await deleted.text();
    console.log("4096-ID ceiling, concurrent rejection, active DELETE, idle retirement, explicit workspace and durable retry recovery passed");
  }
  // Exercise a real bind refusal on every supported OS. On Windows an
  // excluded port is preferred when available; otherwise the live fixture
  // listener supplies the occupied port, as it does on POSIX.
  let conflictPort = port;
  if (process.platform === "win32") {
    const excluded = spawnSync("netsh.exe", ["interface", "ipv4", "show", "excludedportrange", "protocol=tcp"], { encoding: "utf8", windowsHide: true, timeout: 3000 });
    const ranges = (excluded.stdout || "").split(/\r?\n/).map(line => line.match(/^\s+(\d{4,5})\s+\d{4,5}\s/)).filter(Boolean);
    // Do not assume that a listed reservation actually refuses our bind.
    for (const range of ranges) {
      const candidate = Number(range[1]);
      const refused = await new Promise(resolve => {
        const probe = net.createServer();
        probe.once("error", error => resolve(["EACCES", "EADDRINUSE"].includes(error.code)));
        probe.listen(candidate, "127.0.0.1", () => probe.close(() => resolve(false)));
      });
      if (refused) { conflictPort = candidate; break; }
    }
  }
  const conflict = spawn(process.execPath, [entry], { cwd: workspace, env: { ...env, CODEXPRO_PORT: String(conflictPort) }, stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
  let conflictStderr = "";
  conflict.stderr.on("data", c => { conflictStderr = (conflictStderr + String(c)).slice(-4000); });
  conflict.stdout.resume();
  const conflictClosed = once(conflict, "close");
  const conflictExit = await Promise.race([conflictClosed, delay(8000).then(() => null)]);
  if (conflictExit === null) { conflict.kill("SIGKILL"); await conflictClosed; }
  assert(conflictExit, "the unbindable listener did not exit");
  assert.deepEqual(conflictExit, [1, null], "listener refusal must exit nonzero without a signal");
  assert.equal(conflictStderr.split(/\r?\n/).filter(line => line.includes("HTTP listener failed")).length, 1);
  assert.doesNotMatch(conflictStderr, /Unhandled 'error' event/);
  console.log("HTTP active-capacity, protocol rejection, diagnostics and reinitialization passed"+(process.argv.includes("--expiry")?", including idle expiry":""));
} catch(error) {
  console.error(error);
  throw error;
} finally {
  await fs.writeFile(path.join(workspace,"release.marker"),"release").catch(()=>{});
  if(process.argv.includes("--history")) await fs.writeFile(path.join(workspace,"history-release.marker"),"release").catch(()=>{});
  for(let i=0;i<100;i++){
    const marker=await fs.readFile(path.join(workspace,"disconnect.marker"),"utf8").catch(()=>null);
    if(marker===null||marker==="started;finished;")break;
    await delay(100);
  }
  await delay(500);
  await client?.close().catch(()=>{});
  if(child.exitCode===null)child.kill("SIGTERM");
  await Promise.race([exit,delay(8000)]);
  if(child.exitCode===null&&child.signalCode===null){child.kill("SIGKILL");await exit;}
  console.log("fixture cleanup",await removeScratch(scratch));
}
