import assert from "node:assert/strict";
import fs from "node:fs/promises"; import path from "node:path";
import { createScratch, removeScratch } from "../dist/scratchSafety.js";
import { loadConfig } from "../dist/config.js"; import { searchCodexSession, readCodexSession, readCodexSessionAround, listCodexSessions } from "../dist/codexSessions.js";
const scratch=await createScratch(); const root=scratch.root; const codexDir=path.join(root,".codex"); const sessions=path.join(codexDir,"sessions","2026","09","05"); await fs.mkdir(sessions,{recursive:true});
const id="11111111-2222-4333-8444-555555555555"; const source=path.join(sessions,`rollout-${id}.jsonl`); const lines=[];
lines.push(JSON.stringify({timestamp:"2026-09-05T01:00:00Z",type:"session_meta",payload:{id,cwd:root}}));
for(let i=0;i<700;i++) lines.push(JSON.stringify({timestamp:"2026-09-05T01:00:01Z",type:"response_item",payload:{type:"message",role:"assistant",content:`filler ${i}`}}));
lines.push(JSON.stringify({timestamp:"2026-09-05T02:00:00Z",type:"response_item",payload:{type:"message",role:"user",content:"needle alpha beta"}}));
lines.push("{malformed JSONL record");
lines.push(JSON.stringify({timestamp:1e30,type:"response_item",payload:{type:"message",role:"assistant",content:"Readable despite invalid timestamp"}}));
lines.push(JSON.stringify({timestamp:"2026-09-05T02:00:01Z",type:"response_item",payload:{type:"function_call",name:"bash"}}));
lines.push(JSON.stringify({timestamp:"2026-09-05T02:00:02Z",type:"response_item",payload:{type:"function_call_output",output:"secret-looking raw tool output should not be searched by default"}}));
const syntheticSecret="sk-"+"x".repeat(24);
lines.push(JSON.stringify({type:"response_item",payload:{type:"message",role:"assistant",content:"Synthetic credential: "+syntheticSecret}}));
await fs.writeFile(source,lines.join("\n")+"\n");
const base={...process.env,CODEXPRO_ROOT:root,CODEXPRO_ALLOWED_ROOTS:root,CODEXPRO_CODEX_DIR:codexDir,CODEXPRO_CODEX_SESSIONS:"read",CODEXPRO_ALLOW_NO_HTTP_TOKEN:"1",USERPROFILE:root,HOME:root}; const saved=process.env; process.env=base; const config=loadConfig([]);
try { const found=await searchCodexSession(config,{sessionId:id,query:"needle",role:"user",maxResults:5,maxSnippetBytes:80}); assert.equal(found.matches.length,1); assert(found.matches[0].anchor>0); assert(Buffer.byteLength(found.matches[0].snippet,"utf8")<=80);
 const around=await readCodexSessionAround(config,{sessionId:id,anchor:found.matches[0].anchor,beforeMessages:2,afterMessages:3,maxTotalBytes:4000}); assert(around.messages.some(m=>m.content.includes("needle alpha beta")));
 assert.equal(around.requested_anchor,found.matches[0].anchor,"read_codex_session_around must report the requested anchor");
 assert.equal(around.before_messages,2,"read_codex_session_around must report the effective before window");
 assert.equal(around.after_messages,3,"read_codex_session_around must report the effective after window");
 const delta=await readCodexSession(config,{sessionId:id,direction:"tail",maxMessages:120,maxTotalBytes:400000,excludeToolOutputs:true});
 assert(delta.observation && delta.observation.evidence_status==="transcript_only");
 assert(delta.messages.some(m=>m.content==="Readable despite invalid timestamp" && m.ts===undefined));
 assert(delta.observation.user_steering_count>=1);
 assert.equal(delta.observation.resume_cursor,delta.resume_cursor);
 const tool=await searchCodexSession(config,{sessionId:id,query:"bash",tool:"bash",maxResults:5}); assert.equal(tool.matches.length,1); assert.equal(tool.matches[0].tool,"bash");
 await assert.rejects(()=>searchCodexSession({...config,codexSessions:"metadata"},{sessionId:id,query:"needle"}),/read/i);
 const outside=path.join(root,"outside.jsonl"); await fs.writeFile(outside,lines[0]+"\n"); await assert.rejects(()=>searchCodexSession(config,{sourcePath:outside,query:"x"}),/outside configured/i);
 const boundaryId="11111111-2222-4333-8444-555555555557";
 const boundary=path.join(sessions,`rollout-${boundaryId}.jsonl`);
 const boundaryMeta=JSON.stringify({type:"session_meta",payload:{id:boundaryId,cwd:root}});
 const boundaryMessage=JSON.stringify({type:"response_item",payload:{type:"message",role:"user",content:"Boundary fixture"}});
 await fs.writeFile(boundary,["",boundaryMeta,boundaryMessage,""].join(String.fromCharCode(10)));
 const boundaryRead=await readCodexSession(config,{sessionId:boundaryId,maxMessages:4});
 assert.deepEqual(boundaryRead.messages.map(m=>m.content),["Boundary fixture"],"tail scanner repeated a record at a leading newline");
 assert.equal(boundaryRead.has_more,false);
 const malformedId="11111111-2222-4333-8444-555555555559";
 const malformedPath=path.join(sessions,`rollout-${malformedId}.jsonl`);
 await fs.writeFile(malformedPath,[JSON.stringify({type:"session_meta",payload:{id:malformedId,cwd:root}}),"{partial-record",JSON.stringify({type:"response_item",payload:{type:"function_call_output",output:"Unicode 中文 "+"x".repeat(9000)}}),""].join(String.fromCharCode(10)));
 const malformedPage=await readCodexSession(config,{sessionId:malformedId,maxToolOutputBytes:120});
 assert.equal(malformedPage.malformed_records,1,"malformed JSONL must be disclosed");
 assert.equal(malformedPage.truncated,true,"per-tool output limits must be disclosed");
 assert.equal(malformedPage.messages.length,1);
 assert(Buffer.byteLength(malformedPage.messages[0].content,"utf8")<=120);
 const filteredPage=await readCodexSession(config,{sessionId:malformedId,excludeToolOutputs:true});
 assert.equal(filteredPage.malformed_records,1);
 assert.deepEqual(filteredPage.messages,[]);
 // Duplicate session ids must resolve deterministically (newest modification time, then path)
 // and disclose the other candidates instead of relying on scan order.
 const dupId="11111111-2222-4333-8444-555555555560";
 const dupOld=path.join(sessions,`rollout-${dupId}.jsonl`);
 const dupNew=path.join(codexDir,"archived_sessions",`rollout-${dupId}.jsonl`);
 await fs.mkdir(path.join(codexDir,"archived_sessions"),{recursive:true});
 const dupMeta=(copy)=>JSON.stringify({timestamp:"2026-09-05T01:00:00Z",type:"session_meta",payload:{id:dupId,cwd:root,project_dir:copy}});
 await fs.writeFile(dupOld,dupMeta("old-copy")+"\n");
 await fs.writeFile(dupNew,dupMeta("new-copy")+"\n");
 const stale=new Date(Date.now()-600000),fresh=new Date();
 await fs.utimes(dupOld,stale,stale); await fs.utimes(dupNew,fresh,fresh);
 const dupRead=await readCodexSession(config,{sessionId:dupId});
 assert.equal(dupRead.session.source_path,dupNew,"duplicate session id must resolve to the newest modification time");
 assert.deepEqual(dupRead.duplicate_candidates,[dupOld],"duplicate candidates must be disclosed for disambiguation");
 assert.match(dupRead.text,/Duplicate session id/);
 const dupSearch=await searchCodexSession(config,{sessionId:dupId,query:"x",maxResults:1});
 assert.deepEqual(dupSearch.duplicate_candidates,[dupOld]);
 // Listing omissions must be counted and disclosed instead of presenting a capped scan as complete.
 await fs.writeFile(path.join(sessions,"rollout-not-json.jsonl"),"{not-json\n");
 await fs.writeFile(path.join(sessions,"rollout-sub.jsonl"),JSON.stringify({timestamp:"2026-09-05T01:00:00Z",type:"session_meta",payload:{id:"11111111-2222-4333-8444-555555555562",cwd:root,source:{subagent:true}}})+"\n");
 const deepDir=path.join(codexDir,"sessions","d1","d2","d3","d4","d5","d6","d7");
 await fs.mkdir(deepDir,{recursive:true});
 await fs.writeFile(path.join(deepDir,"rollout-deep.jsonl"),JSON.stringify({type:"session_meta",payload:{id:"11111111-2222-4333-8444-555555555561",cwd:root}})+"\n");
 const listed=await listCodexSessions(config,{});
 assert.equal(listed.complete,false,"a scan with omissions must not be reported complete");
 assert.ok(listed.omitted.unparsable>=1,"unparsable sessions must be counted");
 assert.ok(listed.omitted.subagent>=1,"subagent sessions must be counted");
 assert.ok(listed.omitted.capped>=1,"entries beyond the scan caps must be counted");

 // Place a delimiter exactly at the beginning of the last 64 KiB block.
 const blockId="11111111-2222-4333-8444-555555555558";
 const blockPath=path.join(sessions,`rollout-${blockId}.jsonl`);
 const blockMeta=JSON.stringify({type:"session_meta",payload:{id:blockId,cwd:root}});
 const blockPrefix=JSON.stringify({type:"response_item",payload:{type:"message",role:"user",content:"Before boundary"}});
 const blockEnd=JSON.stringify({type:"response_item",payload:{type:"message",role:"assistant",content:"After boundary"}})+String.fromCharCode(10);
 const filler=JSON.stringify({type:"response_item",payload:{type:"message",role:"assistant",content:""}});
 const length=65536-Buffer.byteLength(blockEnd)-Buffer.byteLength(filler)-2;
 const large=JSON.stringify({type:"response_item",payload:{type:"message",role:"assistant",content:"x".repeat(length)}});
 const blockData=[blockMeta,blockPrefix,large,blockEnd].join(String.fromCharCode(10));
 assert.equal(Buffer.from(blockData)[Buffer.byteLength(blockData)-65536],10);
 await fs.writeFile(blockPath,blockData);
 const blockPage=await readCodexSession(config,{sessionId:blockId,maxMessages:3,maxTotalBytes:400000});
 assert.deepEqual(blockPage.messages.map(m=>m.content),["Before boundary","x".repeat(length),"After boundary"]);
 assert.equal(blockPage.has_more,false);
 const narrow=await readCodexSession(config,{sessionId:blockId,maxMessages:1,maxTotalBytes:400000});
 const earlier=await readCodexSession(config,{sessionId:blockId,maxMessages:2,maxTotalBytes:400000,cursor:narrow.next_cursor});
 assert.deepEqual([...earlier.messages,...narrow.messages].map(m=>m.content),blockPage.messages.map(m=>m.content));

 const emptyId="11111111-2222-4333-8444-555555555556";
 const empty=path.join(sessions,`rollout-${emptyId}.jsonl`);
 await fs.writeFile(empty,JSON.stringify({type:"session_meta",payload:{id:emptyId,cwd:root}})+"\n{invalid\n");
 const {Client}=await import("@modelcontextprotocol/client");
 const {StdioClientTransport}=await import("@modelcontextprotocol/client/stdio");
 const {TOOL_CARD_URI}=await import("../dist/toolCardWidget.js");
 const env={...base,CODEXPRO_HOME:path.join(root,"state"),CODEXPRO_TOOL_CARDS:"1"};
 for(const name of ["OPERATION","CHECKPOINT","ACTIVITY","TRUST","GOAL","JOB","BATCH"]) env["CODEXPRO_"+name+"_DIR"]=path.join(root,"state",name.toLowerCase());
 const open=async(mode,cards="1")=>{
   const client=new Client({name:"session-card-smoke",version:"1"});
   try {
     await client.connect(new StdioClientTransport({command:process.execPath,args:["dist/stdio.js","--root",root,"--allow-root",root,"--bash","off","--write","off","--tool-mode","full","--codex-sessions",mode],env:{...env,CODEXPRO_CODEX_SESSIONS:mode,CODEXPRO_TOOL_CARDS:cards}}));
     return client;
   } catch(error) { await client.close(); throw error; }
 };
 const client=await open("read");
 try {
   const tools=(await client.listTools()).tools;
   for(const name of ["read_codex_session","read_codex_session_around"]) assert.equal(tools.find(t=>t.name===name)?._meta?.ui?.resourceUri,TOOL_CARD_URI);
   const resource=await client.readResource({uri:TOOL_CARD_URI});
   assert.match(resource.contents[0].text,/renderCodexSession/);
   const call=args=>client.callTool({name:"read_codex_session",arguments:args});
   const newest=await call({session_id:id,max_messages:2,exclude_tool_outputs:true});
   assert.notEqual(newest.isError,true);
   assert.equal(newest.structuredContent.has_more,true);
   assert.equal(newest.structuredContent.messages.length,2);
   assert(!JSON.stringify(newest).includes(syntheticSecret));
   assert(JSON.stringify(newest).includes("[REDACTED_SECRET]"));
   const older=await call({session_id:id,max_messages:2,exclude_tool_outputs:true,cursor:newest.structuredContent.next_cursor});
   assert.notEqual(older.isError,true);
   assert(older.structuredContent.messages.every(m=>!newest.structuredContent.messages.some(n=>n.content===m.content)));
   assert.deepEqual((await call({session_id:emptyId})).structuredContent.messages,[]);
   const limited=await call({session_id:malformedId,max_tool_output_bytes:120});
   assert.notEqual(limited.isError,true);
   assert.equal(limited.structuredContent.malformed_records,1);
   assert.equal(limited.structuredContent.truncated,true);
   assert.match(limited.content[0].text,/Malformed JSONL records omitted/);
   const context=await client.callTool({name:"read_codex_session_around",arguments:{session_id:malformedId,anchor:0,before_messages:0,max_tool_output_bytes:120}});
   assert.notEqual(context.isError,true);
   assert.equal(context.structuredContent.malformed_records,1);
   assert.equal(context.structuredContent.truncated,true);
   assert.match(context.content[0].text,/Transcript truncated/);
   assert.equal(context.structuredContent.requested_anchor,0,"structured around result must carry the requested anchor");
   assert.equal(context.structuredContent.before_messages,0,"structured around result must carry the effective before window");
   assert.equal(context.structuredContent.after_messages,12,"structured around result must carry the effective after window");

   assert.equal((await call({session_id:"missing-fixture"})).isError,true);
   assert.equal((await call({source_path:outside})).isError,true);
 } finally { await client.close(); }
 const metadata=await open("metadata");
 try {
   assert(!(await metadata.listTools()).tools.some(t=>t.name==="read_codex_session"));
   const metadataList=await metadata.callTool({name:"codex_sessions",arguments:{}});
   assert.equal(metadataList.structuredContent.complete,false);
   assert.ok(metadataList.structuredContent.omitted.unparsable>=1);
   assert.match(metadataList.content[0].text,/Listing incomplete/);
 } finally { await metadata.close(); }
 const dataOnly=await open("read","0");
 try { assert.equal((await dataOnly.listTools()).tools.find(t=>t.name==="read_codex_session")?._meta?.ui?.resourceUri,undefined); } finally { await dataOnly.close(); }
 } finally { process.env=saved; await removeScratch(scratch); }
await assert.rejects(fs.lstat(root),{code:"ENOENT"});
console.log("codex session search smoke passed");
