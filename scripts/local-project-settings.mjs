// Operator-only project settings. Never mount this listener on the tunneled MCP app.
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { isFullyQualifiedNativePath } from './native-path.mjs';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { readWorkspaceProfile, saveWorkspaceProfile, codexProHome } from '../dist/profileStore.js';
import { resolveBashRuntime } from '../dist/bashOps.js';
import { readSettingsJson, updateSettingsJson, SettingsConflictError } from './settings-storage.mjs';
import { MAX_ACTIVE_APPROVAL_CONFIRMATIONS } from '../dist/approvalOps.js';
import { MAX_WORKSPACE_POLICY_BYTES, WORKSPACE_POLICY_FILE } from '../dist/policyOps.js';

// Only the launcher's owned HTTP child can populate this process-local inbox.
// It is a presentation channel, not a grant store or an execution authority.
export function createLocalApprovalInbox() {
  const pending = new Map();
  const idPattern = /^appr_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
  function prune() {
    const now = Date.now();
    for (const [id, entry] of pending) if (Date.parse(entry.expiresAt) <= now) pending.delete(id);
  }
  function accept(message) {
    if (!message || typeof message !== 'object' || typeof message.approvalId !== 'string' || !idPattern.test(message.approvalId)) return false;
    prune();
    const id = message.approvalId;
    if (message.type === 'codexpro:approval:closed') { pending.delete(id); return true; }
    if (message.type !== 'codexpro:approval:pending') return false;
    if (typeof message.url !== 'string' || typeof message.expiresAt !== 'string') return false;
    const url = /^http:\/\/127\.0\.0\.1:(\d{1,5})\/approvals\/(appr_[0-9a-f-]{36})\/confirm\/[0-9a-f]{32}$/.exec(message.url);
    const expires = Date.parse(message.expiresAt);
    if (!url || url[2] !== id || Number(url[1]) < 1 || Number(url[1]) > 65535 ||
        !Number.isFinite(expires) || expires <= Date.now() || expires > Date.now() + 3_600_000 ||
        typeof message.category !== 'string' || message.category.length > 120 ||
        typeof message.workspace !== 'string' || !isFullyQualifiedNativePath(message.workspace) || message.workspace.length > 4096 ||
        !['bash','start_workspace_process'].includes(message.toolName) ||
        pending.has(id) || pending.size >= MAX_ACTIVE_APPROVAL_CONFIRMATIONS) return false;
    pending.set(id, { approvalId:id, expiresAt:message.expiresAt, url:message.url,
      category:message.category, workspace:message.workspace, toolName:message.toolName });
    return true;
  }
  return { accept, list() { prune(); return [...pending.values()].map(entry => ({...entry})); }, clear() { pending.clear(); } };
}

// The launcher owns this private loopback opener for its lifetime. Its separate
// local credential can only obtain a short-lived approval-only editor session;
// it cannot decide a request, change settings, or return confirmation records
// through the shared MCP listener. The caller is the local operator CLI.
export async function startLocalApprovalOpener(root, runningAccess, listApprovals) {
  const key = randomBytes(32).toString('hex');
  const expected = Buffer.from('Bearer '+key);
  let editor, opening=false, closed=false, lastOpened=0, base;
  const server=http.createServer({requestTimeout:10000,headersTimeout:5000,maxHeaderSize:8192},async(req,res)=>{
    res.setHeader('Cache-Control','no-store');
    res.setHeader('Referrer-Policy','no-referrer');
    res.setHeader('X-Content-Type-Options','nosniff');
    res.setHeader('Content-Type','application/json; charset=utf-8');
    const send=(status,value)=>{res.statusCode=status;res.end(JSON.stringify(value));};
    if(closed||req.socket.remoteAddress!=='127.0.0.1'||req.headers.host!==new URL(base).host||
       req.method!=='POST'||req.url!=='/open'||req.headers.origin!==undefined||
       req.headers['transfer-encoding']!==undefined||
       (req.headers['content-length']!==undefined&&req.headers['content-length']!=='0')){
      send(403,{error:'Local operator opener only.'});return;
    }
    const supplied=Buffer.from(req.headers.authorization??'');
    if(supplied.length!==expected.length||!timingSafeEqual(supplied,expected)){
      send(401,{error:'Local operator opener authentication required.'});return;
    }
    if(opening||Date.now()-lastOpened<1000){send(409,{error:'Another local editor opening is in progress.'});return;}
    opening=true;
    try{
      const next=await startLocalProjectSettings(root,runningAccess,listApprovals,{approvalOnly:true});
      if(closed){next.close();send(410,{error:'Launcher closed.'});return;}
      editor?.close();editor=next;lastOpened=Date.now();
      send(200,{url:editor.url});
    }catch{send(503,{error:'Local approval editor unavailable.'});}
    finally{opening=false;}
  });
  server.maxConnections=4;
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  const port=server.address().port;
  base='http://127.0.0.1:'+port;
  server.unref();
  return {port,key,close(){if(closed)return;closed=true;editor?.close();server.close();server.closeAllConnections();}};
}

// Never print this private editor invitation or include it in a thrown error.
export async function requestLocalApprovalEditor(port,key) {
  if(!Number.isInteger(port)||port<1||port>65535||typeof key!=='string'||!/^[a-f0-9]{64}$/.test(key))
    throw new Error('Invalid local approval opener record.');
  try {
    const response=await fetch('http://127.0.0.1:'+port+'/open',{
      method:'POST',headers:{Authorization:'Bearer '+key},redirect:'error',signal:AbortSignal.timeout(15000)
    });
    if(!response.ok)throw new Error('refused');
    const length=Number(response.headers.get('content-length'));
    if(length>1024)throw new Error('invalid');
    const value=await response.json();
    const match=typeof value?.url==='string'&&/^http:\/\/127\.0\.0\.1:(\d{1,5})\/#[a-f0-9]{64}$/.exec(value.url);
    if(!match||Number(match[1])<1||Number(match[1])>65535)throw new Error('invalid');
    return value.url;
  }catch{throw new Error('Local approval editor could not be opened. Check the selected launcher and try again locally.');}
}

const profiles = ['safe', 'full', 'unrestricted'];
const LIMIT = 32;
const BODY_LIMIT = 32768;
// A policy document may itself be 65536 bytes; once wrapped and escaped in the
// save request's JSON this stays far below the bound for any legitimate payload.
const POLICY_BODY_LIMIT = 262144;
const HOOK_ID = /^h[0-9a-f]{16}$/;
const hooksCliPath = path.join(path.dirname(fileURLToPath(import.meta.url)), 'codexpro.mjs');
const samePath = (a,b) => path.relative(a,b) === '';
const inside = (root, target) => { const rel = path.relative(root,target); return !rel || (!path.isAbsolute(rel) && rel !== '..' && !rel.startsWith('..'+path.sep)); };
const revision = profile => createHash('sha256').update(JSON.stringify(profile)).digest('hex');
const fail = (message, status=400) => { const error = new Error(message); error.status=status; throw error; };
function canonical(input) {
  if (!isFullyQualifiedNativePath(input) || input.length > 4096 || Array.from(input).some(c=>c.charCodeAt(0)<32 || c.charCodeAt(0)===127)) fail('Enter an absolute directory path.');
  try {
    const real = fs.realpathSync.native(input);
    if (!fs.statSync(real).isDirectory()) fail('Not a directory.');
    return real;
  } catch { fail('Directory is unavailable or is not a folder: '+input); }
}
function directoryIdentity(target) {
  const real=canonical(target);
  if(!samePath(real,target))fail('Directory canonical identity changed: '+target,409);
  const info=fs.statSync(real,{bigint:true});
  if(info.ino===0n)fail('Directory identity is unavailable: '+target);
  return [String(info.dev),String(info.ino),String(info.birthtimeNs)].join(':');
}
function protectedDirectory(target, profile) {
  // D-046: the Codex CLI home (codexDir, default ~/.codex) is user-owned data
  // of another tool and may be selected as a project workspace. CodexPro's own
  // runtime state and the credential stores (.ssh/.aws/.gnupg/.kube) stay
  // protected at directory review.
  const home = os.homedir();
  const candidates = [codexProHome(),
    ...['CODEXPRO_OPERATION_DIR','CODEXPRO_CHECKPOINT_DIR','CODEXPRO_ACTIVITY_DIR','CODEXPRO_TRUST_DIR','CODEXPRO_GOAL_DIR','CODEXPRO_JOB_DIR','CODEXPRO_BATCH_DIR'].map(k=>process.env[k]),
    ...['.codexpro','.ssh','.aws','.gnupg','.kube'].map(n=>path.join(home,n))].filter(Boolean);
  return candidates.some(p=>{
    const expanded = p.startsWith('~/') || p.startsWith('~'+path.sep) ? path.join(home,p.slice(2)) : path.resolve(p);
    let real = expanded; try { real=fs.realpathSync.native(expanded); } catch {}
    return inside(expanded,target) || inside(real,target);
  }) || target.split(path.sep).some(n=>['.git','.ssh','.codexpro','.codegraph','.aws','.gnupg','.kube'].includes(n.toLowerCase()));
}
function directories(values, root, profile) {
  if (!Array.isArray(values) || values.length>LIMIT) fail('Select at most 32 directories.');
  const result = [];
  for (const value of values) {
    const real = canonical(value);
    if (samePath(real,root)) fail('The primary workspace is already included.');
    if (protectedDirectory(real,profile)) fail('Protected directory cannot be selected: '+real);
    if (samePath(real,path.parse(real).root) || samePath(real,os.homedir())) fail('Select an exact project directory, not a drive or home directory.');
    if (result.some(p=>samePath(p,real))) fail('Duplicate directory: '+real);
    result.push(real);
  }
  return result;
}
function runtimeSelection(profile) {
  return {bashRuntime:profile.bashRuntime??'auto',bashExecutable:profile.bashExecutable??'',gitExecutable:profile.gitExecutable??''};
}
function executablePath(input) {
  if(input==='')return '';
  if(!isFullyQualifiedNativePath(input)||input.length>4096||Array.from(input).some(c=>c.charCodeAt(0)<32||c.charCodeAt(0)===127))fail('Enter an absolute executable path or leave it blank.');
  let real;
  try{real=fs.realpathSync.native(input);if(!fs.statSync(real).isFile())throw Error('Not a file');}catch{fail('Executable file is unavailable: '+input);}
  return real;
}
function validateRuntime(input,current) {
  const previous=runtimeSelection(current);
  if(input===undefined)return previous;
  if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).some(k=>!Object.hasOwn(previous,k)))fail('Invalid shell runtime settings.');
  const next={...previous,...input};
  if(!['auto','native-bash','wsl','powershell','cmd'].includes(next.bashRuntime)||((next.bashRuntime==='wsl'||next.bashRuntime==='powershell'||next.bashRuntime==='cmd')&&process.platform!=='win32'))fail('Choose a supported shell runtime.');
  if(JSON.stringify(next)===JSON.stringify(previous))return previous;
  next.bashExecutable=executablePath(next.bashExecutable);
  next.gitExecutable=executablePath(next.gitExecutable);
  if(next.bashExecutable||next.bashRuntime==='wsl'){
    const runtime=resolveBashRuntime(next);
    if(!runtime.available)fail(runtime.error||'Bash runtime is unavailable.');
  }
  return next;
}
function executableIdentity(file) {
  const real=executablePath(file);
  if(!samePath(real,file))fail('Executable path changed: '+file,409);
  const stat=fs.statSync(real,{bigint:true});
  if(stat.ino===0n)fail('Executable identity is unavailable: '+file);
  return [stat.dev,stat.ino,stat.birthtimeNs,stat.size,stat.mtimeNs].map(String).join(':');
}
function reviewIdentities(selection,profile) {
  const previous=runtimeSelection(profile);
  const paths=selection.projects.map(directoryIdentity);
  if(JSON.stringify(selection.runtime)!==JSON.stringify(previous)){
    for(const file of [selection.runtime.bashExecutable,selection.runtime.gitExecutable])if(file)paths.push(executableIdentity(file));
  }
  return paths;
}
function globalPreferences() {
  const file=path.join(codexProHome(),'user-preferences.json');
  const raw=readSettingsJson(file)??{};
  return {file,raw,revision:revision(raw),selection:{autoUpdateEnabled:raw.autoUpdateEnabled===undefined||raw.autoUpdateEnabled===true,localServiceProbeEnabled:raw.localServiceProbeEnabled===true,scriptExecutionApprovalEnabled:raw.scriptExecutionApprovalEnabled===true}};
}
// Hooks management bridges the local operator to the contract CLI surface.
// The editor never grants hook execution trust; it only lists state and
// persists individual on/off overrides through the same commands an operator
// could run in their terminal.
function terminalQuoted(value) {
  if (process.platform==='win32') return "'"+value.replaceAll("'","''")+"'";
  return "'"+value.replaceAll("'","'\\''")+"'";
}
function hooksCliError(text) {
  const lines=String(text||'').split(/\r?\n/).map(line=>line.trim()).filter(Boolean).filter(line=>!line.startsWith('at '));
  return lines[0]||'Hooks command failed.';
}
function hooksCli(args) {
  return new Promise(resolve=>{
    execFile(process.execPath,[hooksCliPath,...args],{timeout:20000,windowsHide:true,maxBuffer:1048576,encoding:'utf8'},(error,stdout,stderr)=>{
      if(error)resolve({ok:false,error:hooksCliError(stderr||stdout||error.message)});
      else resolve({ok:true,stdout:String(stdout||'')});
    });
  });
}
// Only the --json list commands return JSON; mutating commands report through
// their exit status and a human-readable status line.
async function hooksCliJson(args) {
  const result=await hooksCli(args);
  if(!result.ok)return result;
  const text=result.stdout.trim();
  let parsed;
  try{parsed=JSON.parse(text);}
  catch{
    const start=text.indexOf('{'),end=text.lastIndexOf('}');
    try{parsed=JSON.parse(text.slice(start,end+1));}
    catch{return {ok:false,error:'Hooks command did not return JSON.'};}
  }
  return {ok:true,data:parsed};
}
// Workspace policy bridge. The editor reads and writes .codexpro-policy.json
// with the same identity-checked discipline as saved profiles, and every save
// is validated by the packaged CLI before it is allowed to stand: a document
// the schema rejects can never remain on disk.
function policyIdentityOf(stat) {
  return [stat.dev,stat.ino,stat.birthtimeNs].map(String).join(':');
}
function policyRevision(identity,bytes) {
  return createHash('sha256').update(identity??'absent').update(':').update(bytes).digest('hex');
}
function readPolicySnapshot(root) {
  const file=path.join(root,WORKSPACE_POLICY_FILE);
  let stat;
  try{stat=fs.lstatSync(file,{bigint:true});}
  catch(error){
    if(error.code==='ENOENT')return {exists:false,raw:null,bytes:Buffer.alloc(0),identity:null,revision:policyRevision(null,Buffer.alloc(0))};
    fail('The policy file could not be inspected.');
  }
  if(stat.isSymbolicLink())fail('The policy file must not be a symlink.');
  if(!stat.isFile())fail('The policy file must be a regular file.');
  if(stat.size>BigInt(MAX_WORKSPACE_POLICY_BYTES))fail('The policy file is too large; limit is '+MAX_WORKSPACE_POLICY_BYTES+' bytes.',413);
  let bytes;
  try{bytes=fs.readFileSync(file);}catch{fail('The policy file could not be read.');}
  let raw;
  try{raw=new TextDecoder('utf-8',{fatal:true}).decode(bytes);}catch{fail('The policy file is not valid UTF-8.');}
  const identity=policyIdentityOf(stat);
  return {exists:true,raw,bytes,identity,revision:policyRevision(identity,bytes)};
}
// Runs the packaged `codexpro policy validate` command and reports its single
// JSON verdict line. Spawn failures surface as a bounded generic message; the
// verdict's own error text is already redacted and bounded by dist/policyOps.
function policyValidate(root) {
  return new Promise(resolve=>{
    execFile(process.execPath,[hooksCliPath,'policy','validate','--root',root],{timeout:20000,windowsHide:true,maxBuffer:1048576,encoding:'utf8'},(error,stdout,stderr)=>{
      let verdict=null;
      const line=String(stdout||'').split(/\r?\n/).map(item=>item.trim()).find(item=>item.startsWith('{'));
      try{verdict=JSON.parse(line??'');}catch{}
      if(verdict&&verdict.valid===true)resolve({ok:true,version:typeof verdict.version==='number'?verdict.version:null});
      else if(verdict&&verdict.valid===false)resolve({ok:false,error:String(verdict.error||'validation failed.').replace(/\s+/g,' ').trim().slice(0,480)});
      else{
        const first=String(stderr||'').split(/\r?\n/).map(item=>item.trim()).filter(Boolean)[0];
        resolve({ok:false,error:(first||'Policy validation could not run.').slice(0,300)});
      }
    });
  });
}
function hooksCommands(root) {
  const quoted=terminalQuoted(root);
  return {
    projectCommands:[
      {title:'View project hooks',description:'Inspect hook configuration and its current trust fingerprint.',command:'codexpro hooks project status --root '+quoted},
      {title:'Create hook configuration',description:'Create an empty, untrusted hook file without overwriting an existing file.',command:'codexpro hooks project init --root '+quoted},
      {title:'Add a project hook',description:'Guided local setup: event, executable, argument array and timeout. Adding or editing hooks never grants trust.',command:'codexpro hooks project add --root '+quoted},
      {title:'Enable reviewed project hooks',description:'Review the exact configuration and explicitly confirm its fingerprint locally.',command:'codexpro hooks project enable --root '+quoted},
      {title:'Disable project hooks',description:'Revoke local execution trust without deleting the hook configuration.',command:'codexpro hooks project disable --root '+quoted}
    ],
    globalCommands:[
      {title:'Staged-commit safety status',description:'Inspect the optional user-global commit gate.',command:'codexpro hooks staged-commit status'},
      {title:'Enable staged-commit safety',description:'Enable the packaged commit check for all CodexPro Full workspaces.',command:'codexpro hooks staged-commit enable'},
      {title:'Disable staged-commit safety',description:'Disable only the optional packaged global commit check.',command:'codexpro hooks staged-commit disable'}
    ]
  };
}
function readBody(req,limit=BODY_LIMIT) {
  return new Promise((resolve,reject)=>{
    let size=0; const chunks=[];
    req.on('data',chunk=>{ size+=chunk.length; if(size<=limit)chunks.push(chunk); });
    req.on('end',()=>{ try { if(size>limit)fail('Request is too large.',413); let text;try{text=new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks))}catch{fail('Invalid UTF-8 request body.')};resolve(JSON.parse(text)); } catch(error){reject(error);} });
    req.on('error',reject);
  });
}
const page = String.raw`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>CodexPro Full · Local settings</title><style nonce="NONCE">
:root{color-scheme:light;--bg:#f5f6f8;--card:#fff;--ink:#172230;--muted:#536477;--line:#d5dce5;--accent:#245dcc;--button:#fff;--hover:#eef3ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 system-ui,sans-serif}main{max-width:920px;margin:auto;padding:24px 16px 40px}header{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:18px}h1{font-size:22px;margin:0;letter-spacing:-.5px}h2{font-size:16px;margin:0 0 5px}p{margin:4px 0 12px;color:var(--muted)}.tag{font-size:12px;border:1px solid var(--line);border-radius:20px;padding:5px 10px;color:var(--muted)}section{border:1px solid var(--line);border-radius:12px;background:var(--card);padding:16px;margin-bottom:12px;min-width:0}label{display:block;font-weight:600;margin-bottom:6px}input,select,button{font:inherit;border:1px solid var(--line);border-radius:7px;min-height:40px;padding:8px 12px;background:var(--card);color:var(--ink)}input,select{width:100%;min-width:0}button{cursor:pointer;white-space:normal;font-weight:600}button:hover{background:var(--hover)}button:disabled{opacity:.5;cursor:not-allowed}.primary{background:var(--accent);color:var(--button);border-color:var(--accent)}.primary:hover{filter:brightness(.93);background:var(--accent)}:focus-visible{outline:2px solid var(--accent);outline-offset:2px}.row{display:flex;gap:8px;align-items:center;margin:8px 0;min-width:0}.row input{flex:1}.check{display:flex;align-items:center;gap:8px}.check input{width:16px;min-height:16px;flex-shrink:0}#bash-runtime,#bash-executable,#git-executable{margin-bottom:10px}.paths{list-style:none;padding:0;margin:10px 0}.paths li{display:flex;align-items:center;gap:12px;justify-content:space-between;border-top:1px solid var(--line);padding:8px 0}.paths code,code{overflow-wrap:anywhere;min-width:0;font-size:12px}.paths button{flex-shrink:0;min-height:34px;padding:5px 10px}.empty{color:var(--muted);font-size:13px}.actions{display:flex;justify-content:flex-end;gap:8px;flex-wrap:wrap}.error{color:var(--ink);border-left:3px solid #c34f36;padding-left:8px}dialog{max-width:min(720px,calc(100% - 24px));width:100%;color:var(--ink);background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px}dialog::backdrop{background:#0008}.browse-list{max-height:40vh;overflow:auto;display:grid;gap:5px;margin:10px 0}.browse-list button{text-align:left;overflow-wrap:anywhere}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--bg);padding:12px;border-radius:8px;max-height:45vh;overflow:auto;font-size:12px}[hidden]{display:none!important}@media(max-width:480px){main{padding:15px 12px}.row{flex-wrap:wrap}.row input{flex:1 1 100%}.row button{flex:1}header{align-items:flex-start}.tag{white-space:nowrap}.actions button{flex:1}}
 .locations{display:flex;gap:6px;flex-wrap:wrap;margin:12px 0}.locations button{max-width:100%;overflow-wrap:anywhere;text-align:left;min-height:34px;padding:5px 9px}#running-profile{font-weight:600}#running-projects{margin-bottom:12px}dialog{max-height:calc(100dvh - 24px);overflow:auto}
/* Hooks management view. Theme tokens only; dark values below adapt to an explicit dark preference while the light default stays authoritative. */
@media(prefers-color-scheme:dark){:root{--bg:#11161e;--card:#1c2531;--ink:#eef3fa;--muted:#acbacb;--line:#374353;--accent:#83adff;--button:#111b2d;--hover:#263850}}
.hook-note{color:var(--muted);font-size:13px;margin:6px 0}.hook-trustline{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:10px 0}.chip{font-size:11px;border:1px solid var(--line);border-radius:12px;padding:2px 8px;color:var(--muted);white-space:nowrap}.chip-trusted,.chip-on{border-color:var(--accent);color:var(--accent)}.chip-warn{border-color:#c34f36;color:#c34f36}.chip-off{border-style:dashed}.hook-event{margin:12px 0 2px;min-width:0}.hook-event h3{font-size:12px;letter-spacing:.4px;text-transform:uppercase;color:var(--muted);margin:0 0 2px}.hook-rows{list-style:none;padding:0;margin:0}.hook-row{display:flex;gap:12px;align-items:center;justify-content:space-between;border-top:1px solid var(--line);padding:9px 0;min-width:0;flex-wrap:wrap}.hook-row.hook-off .hook-info{opacity:.62}.hook-info{min-width:0;flex:1 1 240px;display:grid;gap:4px}.hook-chips{display:flex;gap:6px;flex-wrap:wrap;align-items:center}.switch{position:relative;display:inline-flex;align-items:center;gap:8px;cursor:pointer;flex-shrink:0;font-weight:400;margin:0}.switch input{appearance:none;-webkit-appearance:none;width:40px;height:22px;min-height:22px;min-width:40px;padding:0;margin:0;border-radius:20px;border:1px solid var(--line);background:var(--hover);position:relative;cursor:pointer;transition:background .15s,border-color .15s;flex-shrink:0}.switch input::before{content:"";position:absolute;top:2px;left:2px;width:16px;height:16px;border-radius:50%;background:var(--muted);transition:transform .15s,background .15s}.switch input:checked{background:var(--accent);border-color:var(--accent)}.switch input:checked::before{transform:translateX(18px);background:var(--button)}.switch input:disabled{opacity:.5;cursor:not-allowed}.hook-commands{display:grid;gap:10px;margin-top:10px}.hook-command-item{display:flex;gap:12px;align-items:flex-start;justify-content:space-between;flex-wrap:wrap}.hook-command-item>div{min-width:0;flex:1 1 240px}.hook-command-item strong{font-size:13px}.hook-command-item p{margin:2px 0;color:var(--muted);font-size:12px}.hook-command-item code{font-size:12px}.copy-mini{min-height:34px;padding:5px 10px;flex-shrink:0}
#policy-section textarea{display:block;font:12px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace;border:1px solid var(--line);border-radius:7px;padding:8px 10px;background:var(--card);color:var(--ink);width:100%;min-width:0;min-height:64px;resize:vertical}#policy-section textarea:focus-visible,#policy-section input:focus-visible{outline:2px solid var(--accent);outline-offset:2px}#policy-section h3{font-size:12px;letter-spacing:.4px;text-transform:uppercase;color:var(--muted);margin:14px 0 4px}#policy-section .policy-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:8px;margin:8px 0}#policy-section .policy-grid label{font-weight:400;font-size:12px;display:grid;gap:4px;margin:0}#policy-section .policy-grid input,#policy-section .policy-grid select{min-height:34px;padding:6px 10px}#policy-section .policy-note{color:var(--muted);font-size:12px;margin:4px 0}#policy-section label{font-weight:600;font-size:13px}
</style></head><body><main><header><div><h1>Workspace settings</h1><p>Choose what this launcher can access on its next start.</p></div><span class="tag">Local operator</span></header>
<section id="approvals-section" hidden><h2>Pending approvals</h2><p>Select a request to review its exact command and targets. Selecting a request does not approve it or execute the command.</p><ul class="paths" id="approval-requests"></ul><button id="approvals-refresh" type="button">Refresh approvals</button><p id="approvals-message" role="status" aria-live="polite"></p></section>
<section><h2>Primary workspace</h2><code id="root">Loading…</code><p id="current"></p></section>
<section id="running-section" hidden><h2>Running connector — additional roots</h2><p id="running-profile"></p><p id="running-help">These folders are available now. Launch-only arguments are not automatically saved. Import them into the next-launch draft, then review and save.</p><ul class="paths" id="running-projects"></ul><button id="import-running" type="button">Include running project roots in draft</button></section>
<div id="editor" hidden>
<section><label for="profile">Next-launch access profile</label><select id="profile"><option value="">Keep existing default</option><option value="safe">Safe</option><option value="full">Full</option><option value="unrestricted">Unrestricted</option></select><p id="profile-help"></p></section>
<section><h2 id="projects-title">Additional projects</h2><p id="projects-help">Saved independent absolute project folder roots, on any accessible drive. These are restored on the next Safe, Full or legacy launch.</p><ul class="paths" id="projects"></ul><div class="row"><input id="project-input" aria-label="Project directory" placeholder="Absolute project path"><button id="project-browse">Browse</button><button id="project-add">Add project</button></div></section>
<section><h2>Shell and Git runtime</h2><p>Use automatic platform discovery or configure exact executable files. These settings do not enable Bash or unrestricted environment inheritance.</p><label for="bash-runtime">Bash runtime</label><select id="bash-runtime"><option value="auto">Automatic</option><option value="native-bash">Native Bash</option><option value="wsl">WSL (Windows)</option></select><label for="bash-executable">Custom Bash executable (optional)</label><input id="bash-executable" placeholder="Automatic discovery"><label for="git-executable">Custom Git executable (optional)</label><input id="git-executable" placeholder="Automatic discovery"></section>
<section><p id="dirty">No unsaved changes.</p><div class="actions"><button id="discard">Discard</button><button id="review" class="primary">Review changes</button></div></section></div>
<p role="status" aria-live="polite" id="message"></p><button id="reload" hidden>Reload saved settings</button>
<section id="global-editor" hidden><h2>Global preferences</h2><p>These defaults apply to this OS user across workspaces. Existing workspace overrides and capability gates still apply.</p><label class="check"><input type="checkbox" id="auto-update"> Check for stable updates at startup</label><label class="check"><input type="checkbox" id="default-probe"> Enable the default local service probe for eligible workspaces</label><label class="check"><input type="checkbox" id="script-approval"> Require approval when a shell runs a script file (powershell -File, bash script.sh)</label><div class="actions"><button id="global-discard">Discard</button><button id="global-save" class="primary">Save global preferences</button></div><p id="global-message" role="status" aria-live="polite"></p></section>
<section id="hooks-project" hidden><h2>Project hooks</h2><p>Switches persist individual enable or disable overrides for hooks in this workspace configuration. Every row states whether it is configured, whether the configuration fingerprint is trusted, and whether the hook is enabled. This page displays trust and never grants execution trust.</p><div id="hooks-project-state"></div><div id="hook-groups"></div><div class="actions"><button id="hooks-refresh" type="button">Refresh hooks</button></div><details id="hooks-commands"><summary>Local terminal commands</summary><p class="hook-note">Run these in your local terminal for this workspace. The page never executes them.</p><div id="hooks-project-commands" class="hook-commands"></div></details><p id="hooks-project-message" role="status" aria-live="polite"></p></section>
<section id="hooks-global" hidden><h2>Staged-commit safety (user-global)</h2><p>The built-in gate runs the packaged staged-commit check before every <code>git_commit</code> for this OS user, across workspaces. It is off by default, independent of project-hook trust, and never enables any project hook.</p><div id="hooks-global-state"></div><details id="hooks-global-commands-block"><summary>Local terminal commands</summary><div id="hooks-global-commands" class="hook-commands"></div></details><p id="hooks-global-message" role="status" aria-live="polite"></p></section>
<section id="policy-section" hidden><h2>Workspace policy</h2><p>Per-workspace tuning saved as <code>.codexpro-policy.json</code> in the primary workspace. Recorded values can only tighten the launcher&#39;s own settings; they never grant more access. Every save runs the packaged policy validator and restores the previous file when it rejects the document.</p><p id="policy-status" class="hook-note"></p><details id="policy-details"><summary>Edit policy document</summary><label for="policy-version">Policy version</label><select id="policy-version"><option value="1">Version 1 — limits, lists, modes and capability switches</option><option value="2">Version 2 — adds tool rules</option></select><h3>File lists (one item per line)</h3><label for="policy-list-blockedGlobs">Blocked globs — matched paths are never accessed</label><textarea id="policy-list-blockedGlobs" rows="3" spellcheck="false"></textarea><label for="policy-list-importantFiles">Important files — workspace-relative paths kept in context</label><textarea id="policy-list-importantFiles" rows="3" spellcheck="false"></textarea><label for="policy-list-recommendedVerification">Recommended verification commands</label><textarea id="policy-list-recommendedVerification" rows="3" spellcheck="false"></textarea><h3>Mode ceilings (tighten-only)</h3><p class="policy-note">A recorded mode can only restrict the launcher&#39;s own setting; it never enables more. An empty choice records nothing.</p><div id="policy-modes" class="policy-grid"></div><h3>Capability switches</h3><p class="policy-note">false disables the capability; &quot;not recorded&quot; leaves the launcher default untouched.</p><div id="policy-capabilities" class="policy-grid"></div><h3>Numeric limits</h3><p class="policy-note">Empty fields are omitted entirely and keep the built-in default shown as the placeholder.</p><div id="policy-limits" class="policy-grid"></div><h3>Analysis limits</h3><div id="policy-analysis" class="policy-grid"></div><div id="policy-toolrules-block" hidden><h3>Tool rules (version 2)</h3><p class="policy-note">A JSON array of {&quot;action&quot;, &quot;resource&quot;, &quot;effect&quot;} objects; effect is allow or deny. Exact shape is validated on save.</p><textarea id="policy-toolrules" rows="6" spellcheck="false"></textarea></div></details><div class="actions"><button id="policy-discard" type="button">Discard</button><button id="policy-remove" type="button">Remove policy file</button><button id="policy-save" type="button" class="primary">Save workspace policy</button></div><p id="policy-message" role="status" aria-live="polite"></p></section></main>
<dialog id="folder" aria-labelledby="folder-title"><h2 id="folder-title">Select directory</h2><div id="folder-locations" class="locations" aria-label="Drives and locations"></div><label for="folder-path">Location</label><div class="row"><input id="folder-path"><button id="folder-go">Go</button><button id="folder-up">Up</button></div><p id="folder-error" role="status"></p><div class="browse-list" id="folder-list"></div><div class="actions"><button id="folder-cancel">Cancel</button><button id="folder-select" class="primary">Select this folder</button></div></dialog>
<dialog id="confirm" aria-labelledby="review-title"><h2 id="review-title">Review exact changes</h2><p>These canonical directories will be saved for the next manual start. The running connector will not change.</p><pre id="review-text"></pre><div class="actions"><button id="cancel">Cancel</button><button id="save" class="primary">Save reviewed settings</button></div></dialog>
<script nonce="NONCE">
const sessionKey='codexpro-local-operator';
let key=location.hash.slice(1);
try{
  if(/^[a-f0-9]{64}$/.test(key))sessionStorage.setItem(sessionKey,key);
  else if(!key)key=sessionStorage.getItem(sessionKey)||'';
}catch{}
history.replaceState(null,'',location.pathname);
const $=id=>document.getElementById(id);
let saved, draft, reviewId, folderTarget, folderPath, busy=false, globalSaved, globalBusy=false, folderRevision=0, folderSession=0;
const tell=(msg,error=false)=>{$('message').textContent=msg;$('message').classList.toggle('error',error)};
async function api(route,body){const options={headers:{Authorization:'Bearer '+key}};if(body!==undefined){options.method='POST';options.headers['Content-Type']='application/json';options.body=JSON.stringify(body)}const res=await fetch('/api/'+route,options);const value=await res.json();if(res.status===401){key='';try{sessionStorage.removeItem(sessionKey)}catch{}}if(!res.ok)throw Error(value.error||'Request failed');return value}
async function loadApprovals(){try{
  const {requests}=await api('approvals');
  const list=$('approval-requests');list.replaceChildren();
  for(const request of requests){const li=document.createElement('li'),details=document.createElement('div'),id=document.createElement('code'),description=document.createElement('p'),link=document.createElement('a');
    id.textContent=request.approvalId;description.textContent=request.toolName+' · '+request.category+' · '+request.workspace+' · expires '+new Date(request.expiresAt).toLocaleString();
    link.href=request.url;link.textContent='Review request';link.target='_blank';link.rel='noopener noreferrer';details.append(id,description);li.append(details,link);list.append(li);}
  if(!requests.length){const li=document.createElement('li');li.textContent='No current approval requests.';list.append(li);}
  $('approvals-section').hidden=false;$('approvals-message').textContent='';
}catch(e){$('approvals-section').hidden=false;$('approval-requests').replaceChildren();$('approvals-message').textContent='Approval list unavailable. '+e.message;}}
$('approvals-refresh').onclick=loadApprovals;
window.addEventListener('focus',loadApprovals);
const copy=x=>JSON.parse(JSON.stringify(x));
function render(){const list=$('projects');list.replaceChildren();for(const [index,value] of draft.projects.entries()){const li=document.createElement('li'), code=document.createElement('code'),button=document.createElement('button');code.textContent=value;button.textContent='Remove';button.setAttribute('aria-label','Remove '+value);button.onclick=()=>{draft.projects.splice(index,1);render()};li.append(code,button);list.append(li)}if(!draft.projects.length){const li=document.createElement('li');li.className='empty';li.textContent='No additional directories';list.append(li)}
$('profile').value=draft.profile;$('profile').querySelector('[value=""]').disabled=Boolean(saved.selection.profile);
$('bash-runtime').value=draft.runtime.bashRuntime;$('bash-runtime').querySelector('[value="wsl"]').disabled=saved.platform!=='win32';
$('bash-executable').value=draft.runtime.bashExecutable;$('git-executable').value=draft.runtime.gitExecutable;
$('projects-title').textContent=draft.profile==='unrestricted'?'Projects saved for Safe / Full':'Additional projects';
$('profile-help').textContent=draft.profile==='unrestricted'?'Native access to all accessible mounted filesystem roots. Protected paths, workspace numeric ceilings and independent operation safeguards remain enforced; a repository\x27s tool rules, mode restrictions and blocked globs do not bind this profile. Saved projects are retained for Safe and Full.'+(saved.needsUnrestrictedReview?' Your legacy scoped preference stays narrow until you review and save this selection.':''):draft.profile==='full'?'Expanded native access within exact project roots.':draft.profile==='safe'?'Restricted access within configured workspaces.':'Keep the existing default and its independent Bash settings.';
const dirty=JSON.stringify(draft)!==JSON.stringify(saved.selection);const needsReview=saved.needsUnrestrictedReview&&draft.profile==='unrestricted';$('dirty').textContent=dirty?'Unsaved changes.':needsReview?'Review required to enable native filesystem access.':'No unsaved changes.';$('review').disabled=busy||(!dirty&&!needsReview);$('discard').disabled=busy||!dirty;renderRunning()}
function renderRunning(){const live=saved.running;$('running-section').hidden=!live;if(!live)return;$('running-profile').textContent='Active access profile: '+live.profile;const list=$('running-projects');list.replaceChildren();for(const value of live.projects){const li=document.createElement('li'),code=document.createElement('code');code.textContent=value;li.append(code);list.append(li)}if(!live.projects.length){const li=document.createElement('li');li.textContent='No running additional roots';list.append(li)}$('running-help').textContent=live.profile==='unrestricted'?'These are running filesystem roots, not ordinary project grants. They are not copied into saved projects.':'These folders are available now. Launch-only arguments are not automatically saved. Include them in the next-launch draft, then review and save.';$('import-running').hidden=live.profile==='unrestricted';$('import-running').disabled=live.profile==='unrestricted'||!live.projects.some(value=>!draft.projects.includes(value));}
$('import-running').onclick=()=>{if(!saved.running||saved.running.profile==='unrestricted')return;const merged=[...new Set([...draft.projects,...saved.running.projects])];if(merged.length>32)return tell('At most 32 directories. Remove unwanted entries first.',true);draft.projects=merged;render();tell('Running project roots added to draft. Review and save to persist them.')};
async function load(){try{saved=await api('state');draft=copy(saved.selection);$('root').textContent=saved.root;$('current').textContent='Saved profile: '+(draft.profile||'Default / legacy')+' · Changes apply on next start.';$('editor').hidden=false;$('reload').hidden=true;render();tell('')}catch(e){tell(e.message+' Open a new local settings session from the launcher (o).',true)}}
function add(field,id){const input=$(id),value=input.value.trim();if(!value)return tell('Enter a directory or choose Browse.',true);if(draft[field].includes(value))return tell('Directory is already listed.',true);if(draft[field].length>=32)return tell('At most 32 directories.',true);draft[field].push(value);input.value='';render();tell('')}
$('project-add').onclick=()=>add('projects','project-input');
$('profile').onchange=()=>{draft.profile=$('profile').value;render()};
$('bash-runtime').onchange=()=>{draft.runtime.bashRuntime=$('bash-runtime').value;render()};
for(const [id,field] of [['bash-executable','bashExecutable'],['git-executable','gitExecutable']])$(id).oninput=()=>{draft.runtime[field]=$(id).value;render()};
$('discard').onclick=()=>{draft=copy(saved.selection);render();tell('Edits discarded.')};
function invalidateFolder(message){
  folderRevision++;folderPath=undefined;
  $('folder-select').disabled=true;$('folder-up').disabled=true;
  $('folder-list').replaceChildren();$('folder-error').textContent=message;
}
async function browse(value){
  invalidateFolder('Loading directories…');
  const request=folderRevision;
  const current=()=>request===folderRevision&&$('folder').open;
  try{
    const data=await api('folders?path='+encodeURIComponent(value||''));
    if(!current())return;
    folderPath=data.path;$('folder-path').value=data.path;$('folder-up').disabled=!data.parent;$('folder-up').onclick=()=>browse(data.parent);$('folder-list').replaceChildren();
    for(const dir of data.directories){const button=document.createElement('button');button.textContent=dir.name;button.onclick=()=>browse(dir.path);$('folder-list').append(button)}
    const ineligible=data.path===saved.root||data.path===data.driveRoot||data.path===data.home;
    $('folder-error').textContent=ineligible?'Choose a different, exact directory.':data.truncated?'Showing the first 200 directories. Enter a more specific location.':'';$('folder-select').disabled=ineligible;
  }catch(e){if(current()){$('folder-error').textContent=e.message;$('folder-select').disabled=true}}
}
async function openFolder(id){folderTarget=id;folderPath=undefined;const session=++folderSession;const current=()=>session===folderSession&&$('folder').open;$('folder-list').replaceChildren();$('folder-locations').replaceChildren();$('folder-path').value=$(id).value||'';$('folder').showModal();invalidateFolder('Choose a drive or location, or enter an absolute folder path.');const locationRequest=folderRevision;try{const data=await api('locations');if(!current())return;for(const dir of data.locations){const button=document.createElement('button');button.textContent=dir.name;button.onclick=()=>browse(dir.path);$('folder-locations').append(button)}}catch(e){if(current()&&locationRequest===folderRevision)$('folder-error').textContent=e.message}if(current()&&locationRequest===folderRevision&&$(id).value)browse($(id).value)}
$('project-browse').onclick=()=>openFolder('project-input');$('folder-go').onclick=()=>browse($('folder-path').value);
$('folder-path').oninput=()=>invalidateFolder('Resolve the entered location with Go or Enter.');
$('folder-path').onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();browse($('folder-path').value)}};
$('folder').addEventListener('close',()=>{if(!$('folder').open){folderSession++;folderRevision++;folderPath=undefined}});
$('folder-cancel').onclick=()=>$('folder').close();$('folder-select').onclick=()=>{if(!folderPath||$('folder-select').disabled)return;$(folderTarget).value=folderPath;$('folder').close()};
$('review').onclick=async()=>{busy=true;render();try{const result=await api('review',{revision:saved.revision,...draft,unrestrictedHostAccess:draft.profile==='unrestricted'});reviewId=result.id;$('review-text').textContent='Profile: '+(result.selection.profile||'Default / legacy')+'\n\nProjects:\n'+(result.selection.projects.join('\n')||'(none)')+(result.selection.unrestrictedHostAccess?'\n\nFilesystem access: all accessible mounted roots. Protected paths and independent operation safeguards remain active.':'');$('review-text').textContent+='\n\nBash runtime: '+result.selection.runtime.bashRuntime+'\nBash executable: '+(result.selection.runtime.bashExecutable||'Automatic')+'\nGit executable: '+(result.selection.runtime.gitExecutable||'Automatic');$('confirm').showModal();tell('')}catch(e){tell(e.message,true);$('reload').hidden=false}finally{busy=false;render()}};
$('cancel').onclick=()=>{$('confirm').close();reviewId=null};
$('save').onclick=async()=>{$('save').disabled=true;try{await api('save',{id:reviewId});$('confirm').close();await load();tell('Saved. Your next manual codexpro start restores these selections. Press o again to refresh the main dashboard.')}catch(e){$('confirm').close();tell(e.message,true);$('reload').hidden=false}finally{$('save').disabled=false;reviewId=null}};
function globalDraft(){return {autoUpdateEnabled:$('auto-update').checked,localServiceProbeEnabled:$('default-probe').checked,scriptExecutionApprovalEnabled:$('script-approval').checked}}
function globalDirty(){return globalSaved&&JSON.stringify(globalDraft())!==JSON.stringify(globalSaved.selection)}
function renderGlobals(){if(!globalSaved)return;$('auto-update').disabled=globalBusy;$('default-probe').disabled=globalBusy;$('script-approval').disabled=globalBusy;$('global-save').disabled=globalBusy||!globalDirty();$('global-discard').disabled=globalBusy||!globalDirty()}
async function loadGlobals(){try{globalSaved=await api('global');$('auto-update').checked=globalSaved.selection.autoUpdateEnabled;$('default-probe').checked=globalSaved.selection.localServiceProbeEnabled;$('script-approval').checked=globalSaved.selection.scriptExecutionApprovalEnabled;$('global-editor').hidden=false;renderGlobals()}catch(e){$('global-editor').hidden=false;$('global-message').textContent=e.message;$('auto-update').disabled=true;$('default-probe').disabled=true;$('script-approval').disabled=true;$('global-save').disabled=true;$('global-discard').disabled=true}}
$('auto-update').onchange=renderGlobals;$('default-probe').onchange=renderGlobals;$('script-approval').onchange=renderGlobals;
$('global-discard').onclick=()=>{$('auto-update').checked=globalSaved.selection.autoUpdateEnabled;$('default-probe').checked=globalSaved.selection.localServiceProbeEnabled;$('script-approval').checked=globalSaved.selection.scriptExecutionApprovalEnabled;renderGlobals();$('global-message').textContent='Global edits discarded.'};
$('global-save').onclick=async()=>{globalBusy=true;renderGlobals();try{await api('global',{revision:globalSaved.revision,...globalDraft()});await loadGlobals();if(saved&&draft&&JSON.stringify(draft)===JSON.stringify(saved.selection))await load();$('global-message').textContent='Global defaults saved. Reopen the main dashboard to refresh inherited workspace defaults.'}catch(e){$('global-message').textContent=e.message}finally{globalBusy=false;renderGlobals()}};
let hooksData=null,hooksBusyIds=new Set(),hooksGlobalBusy=false,hooksLoadBusy=false;
const HOOK_EVENTS=['session_start','before_tool','after_tool','task_end'],HOOK_ID_PATTERN=/^h[0-9a-f]{16}$/;
const el=(tag,cls,text)=>{const node=document.createElement(tag);if(cls)node.className=cls;if(text!==undefined)node.textContent=text;return node};
const chip=(label,cls)=>el('span','chip'+(cls?' '+cls:''),label);
function commandItem(item){const wrap=el('div','hook-command-item'),info=el('div');info.append(el('strong',null,item.title),el('p',null,item.description),el('code',null,item.command));const button=el('button','copy-mini','Copy');button.type='button';button.dataset.copy=item.command;button.setAttribute('aria-label','Copy command: '+item.title);wrap.append(info,button);return wrap}
function renderCommands(id,items){const host=$(id);host.replaceChildren();for(const item of items||[])if(item&&item.title&&item.command)host.append(commandItem(item))}
function normalizeHooks(raw){const seen=new Set(),rows=[];if(!Array.isArray(raw))return rows;for(const item of raw){if(!item||typeof item!=='object')continue;const id=item.id,command=item.command;if(typeof id!=='string'||!HOOK_ID_PATTERN.test(id)||typeof command!=='string'||seen.has(id))continue;seen.add(id);rows.push({id,command,event:HOOK_EVENTS.includes(item.event)?item.event:'other',args:Array.isArray(item.args)?item.args.filter(value=>typeof value==='string'):[],disabled:item.disabled===true})}rows.sort((a,b)=>{const ea=HOOK_EVENTS.indexOf(a.event),eb=HOOK_EVENTS.indexOf(b.event);return (ea<0?HOOK_EVENTS.length:ea)-(eb<0?HOOK_EVENTS.length:eb)||a.id.localeCompare(b.id)});return rows}
function renderHooks(){if(!hooksData)return;renderCommands('hooks-project-commands',hooksData.projectCommands);renderCommands('hooks-global-commands',hooksData.globalCommands);renderHooksProject();renderHooksGlobal()}
function renderHooksProject(){
  $('hooks-project').hidden=false;
  const state=$('hooks-project-state');state.replaceChildren();
  const groups=$('hook-groups');groups.replaceChildren();
  const project=hooksData.project;
  if(!project||!project.ok){state.append(el('p','hook-note','Hook management is unavailable right now: '+((project&&project.error)||'local hooks command failed')+' Use Refresh, or the local terminal commands below.'));return}
  const data=project.data&&typeof project.data==='object'?project.data:{};
  const trusted=data.trusted===true;
  const fingerprint=typeof data.fingerprintSha256==='string'&&data.fingerprintSha256?data.fingerprintSha256:null;
  const trustLine=el('div','hook-trustline');
  trustLine.append(chip(trusted?'trusted':'trust required',trusted?'chip-trusted':'chip-warn'));
  if(fingerprint){const code=el('code',null,'sha256 '+fingerprint);code.dataset.hookFingerprint='';trustLine.append(code)}
  state.append(trustLine);
  if(typeof data.configPath==='string'&&data.configPath){const line=el('p','hook-note','Configuration file: ');line.append(el('code',null,data.configPath));state.append(line)}
  if(!trusted){
    state.append(el('p','hook-note','This configuration is not trusted locally. Switches stay unavailable until you review and trust the exact fingerprint in your terminal; this page never grants trust.'));
    const enable=(hooksData.projectCommands||[]).find(item=>item&&typeof item.command==='string'&&item.command.includes(' hooks project enable '));
    if(enable)state.append(commandItem(enable));
  }
  const rows=normalizeHooks(data.hooks);
  if(!rows.length){groups.append(el('p','empty','No hooks are configured for this workspace. Use the local terminal commands below to create or add one.'));return}
  let currentEvent=null,list=null;
  for(const row of rows){
    if(row.event!==currentEvent){currentEvent=row.event;const block=el('div','hook-event');block.append(el('h3',null,currentEvent));list=el('ul','hook-rows');block.append(list);groups.append(block)}
    const li=el('li','hook-row'+(row.disabled?' hook-off':''));li.dataset.hookRow=row.id;
    const info=el('div','hook-info');
    info.append(el('code',null,[row.command].concat(row.args).join(' ')));
    const chips=el('div','hook-chips');
    chips.append(chip('configured'));
    chips.append(chip(trusted?'trusted':'untrusted',trusted?'chip-trusted':'chip-warn'));
    chips.append(chip(row.disabled?'disabled by switch':'enabled',row.disabled?'chip-off':'chip-on'));
    info.append(chips);li.append(info);
    const label=el('label','switch');
    const box=document.createElement('input');box.type='checkbox';box.dataset.hookToggle=row.id;box.checked=!row.disabled;box.disabled=!trusted||hooksBusyIds.has(row.id);
    box.setAttribute('aria-label','Enable or disable '+row.event+' hook '+[row.command].concat(row.args).join(' '));
    label.append(box);li.append(label);
    box.addEventListener('change',()=>toggleHook(row.id,box.checked));
    list.append(li);
  }
}
async function toggleHook(id,enabled){
  if(hooksBusyIds.has(id))return;
  hooksBusyIds.add(id);$('hooks-project-message').textContent='';
  try{const result=await api('hooks/project',{id,enabled});if(result&&result.project)hooksData={...hooksData,project:result.project};$('hooks-project-message').textContent='Hook switch saved.'}
  catch(error){$('hooks-project-message').textContent=error.message}
  finally{hooksBusyIds.delete(id);renderHooksProject()}
}
function stagedCommitSafetyOf(data){
  if(!data||typeof data!=='object')return false;
  if(data.stagedCommitSafety===true)return true;
  if(data.stagedCommitSafety===false)return false;
  if(Array.isArray(data.hooks)){const entry=data.hooks.find(item=>item&&item.name==='stagedCommitSafety');if(entry)return entry.enabled===true}
  return false;
}
function renderHooksGlobal(){
  $('hooks-global').hidden=false;
  const state=$('hooks-global-state');state.replaceChildren();
  const global=hooksData.global;
  if(!global||!global.ok){state.append(el('p','hook-note','Staged-commit safety status is unavailable: '+((global&&global.error)||'local hooks command failed')+' Use the local terminal commands below.'));return}
  const on=stagedCommitSafetyOf(global.data);
  const row=el('div','hook-row');
  const info=el('div','hook-info');
  info.append(el('strong',null,on?'On: the packaged gate runs before every git_commit in this user\x27s workspaces.':'Off: git_commit is not gated for this user.'));
  const chips=el('div','hook-chips');chips.append(chip(on?'enabled':'off',on?'chip-on':'chip-off'));
  info.append(chips);
  const label=el('label','switch');
  const box=document.createElement('input');box.type='checkbox';box.id='staged-commit-toggle';box.checked=on;box.disabled=hooksGlobalBusy;
  box.setAttribute('aria-label','Enable or disable staged-commit safety');
  label.append(box);row.append(info,label);state.append(row);
  box.addEventListener('change',()=>toggleGlobal(box.checked));
}
async function toggleGlobal(enabled){
  if(hooksGlobalBusy)return;
  hooksGlobalBusy=true;$('hooks-global-message').textContent='';
  renderHooksGlobal();
  try{const result=await api('hooks/global',{enabled});if(result&&result.global)hooksData={...hooksData,global:result.global};$('hooks-global-message').textContent='Staged-commit safety '+(enabled?'enabled.':'disabled.')}
  catch(error){$('hooks-global-message').textContent=error.message}
  finally{hooksGlobalBusy=false;renderHooksGlobal()}
}
async function loadHooks(){
  if(hooksLoadBusy)return;hooksLoadBusy=true;
  $('hooks-project').hidden=false;$('hooks-global').hidden=false;
  $('hooks-project-state').replaceChildren(el('p','empty','Loading hooks…'));
  $('hooks-global-state').replaceChildren(el('p','empty','Loading staged-commit safety status…'));
  $('hook-groups').replaceChildren();
  try{hooksData=await api('hooks')}
  catch(error){hooksData={project:{ok:false,error:error.message},global:{ok:false,error:error.message},projectCommands:[],globalCommands:[]}}
  renderHooks();hooksLoadBusy=false;
}
async function copyText(text,button){
  const original=button.textContent;let copied=false;
  try{await navigator.clipboard.writeText(text);copied=true}
  catch{try{const area=document.createElement('textarea');area.value=text;area.setAttribute('readonly','');area.style.position='fixed';area.style.opacity='0';document.body.append(area);area.select();copied=document.execCommand('copy');area.remove()}catch{}}
  button.textContent=copied?'Copied':'Copy failed';
  setTimeout(()=>{button.textContent=original},1500);
}
document.addEventListener('click',event=>{const button=event.target instanceof Element?event.target.closest('[data-copy]'):null;if(button)copyText(button.dataset.copy,button)});
$('hooks-refresh').onclick=()=>{if(!hooksLoadBusy)loadHooks()};
// Workspace policy editor. The form is the single source of the draft: every
// keystroke re-serializes the document, unset fields are omitted entirely
// (the strict schema rejects nulls), and saving round-trips through the
// packaged validator, which refuses and restores on any schema violation.
let policySaved=null,policyBusy=false,policyReadOnly=false,policyBaseline='',policyMessage='';
const POLICY_LISTS=['blockedGlobs','importantFiles','recommendedVerification'];
const POLICY_MODE_TITLES={bashMode:'Bash mode (off/safe/full)',writeMode:'Write mode (off/handoff/workspace)',toolMode:'Tool surface (minimal/standard/full)',codexSessions:'Codex sessions (off/metadata/read)'};
const POLICY_MODE_CHOICES={bashMode:['off','safe','full'],writeMode:['off','handoff','workspace'],toolMode:['minimal','standard','full'],codexSessions:['off','metadata','read']};
const POLICY_CAPABILITIES={analysisEnabled:'Analysis',allowGitPush:'Git push',codeGraphEnabled:'CodeGraph index',lspEnabled:'LSP server',artifactExportEnabled:'Artifact export',localServiceProbeEnabled:'Local service probe',goalsEnabled:'Goals'};
const POLICY_LIMIT_FIELDS=[['maxReadBytes',180000],['maxWriteBytes',1000000],['maxOutputBytes',120000],['maxBashObservedOutputBytes',16000000],['maxBashTimeoutMs',600000],['maxWorkspaceProcesses',8],['maxProcessOutputBytes',2000000],['maxProcessReadBytes',120000],['maxCheckOutputBytes',120000],['maxImportBytes',5000000],['maxSearchResults',200],['maxOperationBytes',20000000],['maxOperationFiles',128],['maxOperationDurationMs',600000],['maxOperationReceipts',256],['maxArchiveCompressedBytes',50000000],['maxArchiveEntries',1024],['maxArchiveExpandedBytes',100000000],['maxArchiveCompressionRatio',100],['maxDocumentBytes',20000000],['maxDocumentOutputBytes',180000],['maxExportBytes',5000000],['maxGoals',128],['maxGoalTasks',64],['maxGoalWorkers',4]];
const POLICY_ANALYSIS_FIELDS=[['maxInventoryFiles',20000],['maxAnalyzedFiles',5000],['maxScannedBytes',67108864],['maxSymbols',100000],['maxRelationships',250000]];
const POLICY_KNOWN_LIMITS=new Set(POLICY_LIMIT_FIELDS.map(([key])=>key));
const POLICY_KNOWN_ANALYSIS=new Set(POLICY_ANALYSIS_FIELDS.map(([key])=>key));
function policyVersion(){return $('policy-version').value==='2'?2:1}
function buildPolicyForm(){
  const modes=$('policy-modes');
  for(const [key,title] of Object.entries(POLICY_MODE_TITLES)){
    const label=document.createElement('label');label.textContent=title;label.htmlFor='policy-mode-'+key;
    const select=document.createElement('select');select.id='policy-mode-'+key;
    select.append(new Option('Not recorded',''));
    for(const value of POLICY_MODE_CHOICES[key])select.append(new Option(value,value));
    select.onchange=()=>{$('policy-toolrules-block').hidden=policyVersion()!==2;renderPolicy()};
    modes.append(label,select);
  }
  const caps=$('policy-capabilities');
  for(const [key,title] of Object.entries(POLICY_CAPABILITIES)){
    const label=document.createElement('label');label.textContent=title;label.htmlFor='policy-cap-'+key;
    const select=document.createElement('select');select.id='policy-cap-'+key;
    select.append(new Option('Not recorded',''),new Option('true — enabled','true'),new Option('false — disabled','false'));
    select.onchange=renderPolicy;caps.append(label,select);
  }
  const limits=$('policy-limits');
  for(const [key,placeholder] of POLICY_LIMIT_FIELDS){
    const label=document.createElement('label');label.textContent=key;label.htmlFor='policy-limit-'+key;
    const input=document.createElement('input');input.type='number';input.id='policy-limit-'+key;input.min='1';input.step='1';input.placeholder=String(placeholder);
    input.oninput=renderPolicy;limits.append(label,input);
  }
  const analysis=$('policy-analysis');
  for(const [key,placeholder] of POLICY_ANALYSIS_FIELDS){
    const label=document.createElement('label');label.textContent=key;label.htmlFor='policy-analysis-'+key;
    const input=document.createElement('input');input.type='number';input.id='policy-analysis-'+key;input.min='1';input.step='1';input.placeholder=String(placeholder);
    input.oninput=renderPolicy;analysis.append(label,input);
  }
}
function policyRenderable(doc){
  if(!doc||typeof doc!=='object'||Array.isArray(doc))return false;
  if(doc.version!==1&&doc.version!==2)return false;
  const known=new Set(['version',...POLICY_LISTS,...Object.keys(POLICY_MODE_TITLES),...Object.keys(POLICY_CAPABILITIES),'limits','analysisLimits']);
  if(doc.version===2)known.add('toolRules');
  for(const key of Object.keys(doc))if(!known.has(key))return false;
  const plain=value=>Boolean(value)&&typeof value==='object'&&!Array.isArray(value);
  for(const key of POLICY_LISTS)if(doc[key]!==undefined&&(!Array.isArray(doc[key])||doc[key].some(item=>typeof item!=='string')))return false;
  for(const key of Object.keys(POLICY_MODE_CHOICES))if(doc[key]!==undefined&&!POLICY_MODE_CHOICES[key].includes(doc[key]))return false;
  for(const key of Object.keys(POLICY_CAPABILITIES))if(doc[key]!==undefined&&typeof doc[key]!=='boolean')return false;
  if(doc.limits!==undefined){if(!plain(doc.limits))return false;for(const [key,value] of Object.entries(doc.limits))if(!POLICY_KNOWN_LIMITS.has(key)||typeof value!=='number'||!Number.isFinite(value))return false;}
  if(doc.analysisLimits!==undefined){if(!plain(doc.analysisLimits))return false;for(const [key,value] of Object.entries(doc.analysisLimits))if(!POLICY_KNOWN_ANALYSIS.has(key)||typeof value!=='number'||!Number.isFinite(value))return false;}
  if(doc.version===2&&doc.toolRules!==undefined&&(!Array.isArray(doc.toolRules)||doc.toolRules.some(rule=>!rule||typeof rule!=='object'||Array.isArray(rule))))return false;
  return true;
}
function fillPolicyForm(doc){
  $('policy-version').value=doc?String(doc.version):'1';
  for(const key of POLICY_LISTS)$('policy-list-'+key).value=doc&&Array.isArray(doc[key])?doc[key].join('\n'):'';
  for(const key of Object.keys(POLICY_MODE_CHOICES))$('policy-mode-'+key).value=doc&&doc[key]!==undefined?doc[key]:'';
  for(const key of Object.keys(POLICY_CAPABILITIES))$('policy-cap-'+key).value=doc&&typeof doc[key]==='boolean'?String(doc[key]):'';
  for(const [key] of POLICY_LIMIT_FIELDS)$('policy-limit-'+key).value=doc&&doc.limits&&doc.limits[key]!==undefined?String(doc.limits[key]):'';
  for(const [key] of POLICY_ANALYSIS_FIELDS)$('policy-analysis-'+key).value=doc&&doc.analysisLimits&&doc.analysisLimits[key]!==undefined?String(doc.analysisLimits[key]):'';
  $('policy-toolrules').value=doc&&doc.version===2&&Array.isArray(doc.toolRules)?JSON.stringify(doc.toolRules,null,2):'';
  $('policy-toolrules-block').hidden=policyVersion()!==2;
}
function policyDraftDoc(){
  const doc={version:policyVersion()};
  for(const key of POLICY_LISTS){const items=$('policy-list-'+key).value.split(/\r?\n/).map(item=>item.trim()).filter(Boolean);if(items.length)doc[key]=items;}
  for(const key of Object.keys(POLICY_MODE_CHOICES)){const value=$('policy-mode-'+key).value;if(value)doc[key]=value;}
  for(const key of Object.keys(POLICY_CAPABILITIES)){const value=$('policy-cap-'+key).value;if(value!=='')doc[key]=value==='true';}
  const limits={},analysis={};
  for(const [key] of POLICY_LIMIT_FIELDS){const raw=$('policy-limit-'+key).value.trim();if(raw!=='')limits[key]=Number(raw);}
  if(Object.keys(limits).length)doc.limits=limits;
  for(const [key] of POLICY_ANALYSIS_FIELDS){const raw=$('policy-analysis-'+key).value.trim();if(raw!=='')analysis[key]=Number(raw);}
  if(Object.keys(analysis).length)doc.analysisLimits=analysis;
  if(doc.version===2){const raw=$('policy-toolrules').value.trim();if(raw){const rules=JSON.parse(raw);if(!Array.isArray(rules))throw Error('Tool rules must be a JSON array.');doc.toolRules=rules;}}
  return doc;
}
function policyDirtyState(){
  if(!policySaved||policyReadOnly)return {dirty:false,note:''};
  try{const text=JSON.stringify(policyDraftDoc(),null,2)+'\n';return {dirty:text!==policyBaseline,note:''};}
  catch(error){return {dirty:true,note:error.message}}
}
function policyDirty(){return policyDirtyState().dirty}
function renderPolicy(){
  if(!policySaved)return;
  const {dirty,note}=policyDirtyState();
  $('policy-status').textContent=policySaved.exists
    ?'Policy file present · '+policySaved.bytes+' bytes.'+(policyReadOnly?' This file cannot be rendered as a policy form; edit it in a terminal or remove it.':policySaved.valid===false?' The packaged validator rejects this file: '+policySaved.invalidReason:'')
    :'No policy file yet. Saving creates .codexpro-policy.json in the primary workspace.';
  $('policy-message').textContent=note?note+' Save stays unavailable until tool rules are a valid JSON array.':policyMessage;
  const locked=policyBusy||policyReadOnly;
  $('policy-version').disabled=locked;
  for(const key of POLICY_LISTS)$('policy-list-'+key).disabled=locked;
  for(const key of Object.keys(POLICY_MODE_CHOICES))$('policy-mode-'+key).disabled=locked;
  for(const key of Object.keys(POLICY_CAPABILITIES))$('policy-cap-'+key).disabled=locked;
  for(const [key] of POLICY_LIMIT_FIELDS)$('policy-limit-'+key).disabled=locked;
  for(const [key] of POLICY_ANALYSIS_FIELDS)$('policy-analysis-'+key).disabled=locked;
  $('policy-toolrules').disabled=locked;
  $('policy-save').disabled=locked||!dirty||Boolean(note);
  $('policy-discard').disabled=locked||!dirty;
  $('policy-remove').disabled=policyBusy||!policySaved.exists;
}
function policyBaselineFrom(){policyBaseline=policyReadOnly?policySaved.raw:JSON.stringify(policyDraftDoc(),null,2)+'\n'}
async function loadPolicy(){
  policyReadOnly=false;policyMessage='';
  $('policy-section').hidden=false;
  $('policy-status').textContent='Loading workspace policy…';
  try{
    policySaved=await api('policy');
    let parsed=null;
    if(policySaved.exists){try{parsed=JSON.parse(policySaved.raw);}catch{parsed=null;}}
    policyReadOnly=policySaved.exists&&!policyRenderable(parsed);
    fillPolicyForm(policyReadOnly?null:parsed);
    policyBaselineFrom(parsed);
  }catch(error){
    policySaved=null;
    $('policy-status').textContent='Workspace policy is unavailable: '+error.message;
    $('policy-message').textContent='';
    for(const id of ['policy-save','policy-discard','policy-remove'])$(id).disabled=true;
    return;
  }
  renderPolicy();
}
$('policy-version').onchange=()=>{$('policy-toolrules-block').hidden=policyVersion()!==2;renderPolicy()};
for(const id of ['policy-list-blockedGlobs','policy-list-importantFiles','policy-list-recommendedVerification','policy-toolrules'])$(id).oninput=renderPolicy;
$('policy-save').onclick=async()=>{
  if(policyBusy||!policySaved)return;
  policyBusy=true;policyMessage='';renderPolicy();
  try{
    const text=JSON.stringify(policyDraftDoc(),null,2)+'\n';
    await api('policy',{revision:policySaved.revision,expectExists:policySaved.exists,text});
    await loadPolicy();
    policyMessage='Workspace policy saved and validated.';
  }catch(error){policyMessage=error.message;}
  finally{policyBusy=false;renderPolicy();}
};
$('policy-discard').onclick=()=>{
  if(policyBusy||!policySaved)return;
  let parsed=null;
  if(policySaved.exists){try{parsed=JSON.parse(policySaved.raw);}catch{parsed=null;}}
  policyReadOnly=policySaved.exists&&!policyRenderable(parsed);
  fillPolicyForm(policyReadOnly?null:parsed);
  policyBaselineFrom(parsed);
  policyMessage='Policy edits discarded.';renderPolicy();
};
$('policy-remove').onclick=async()=>{
  if(policyBusy||!policySaved||!policySaved.exists)return;
  if(!window.confirm('Remove .codexpro-policy.json from this workspace? The launcher falls back to its built-in defaults.'))return;
  policyBusy=true;policyMessage='';renderPolicy();
  try{await api('policy/remove',{revision:policySaved.revision});await loadPolicy();policyMessage='Workspace policy removed.';}
  catch(error){policyMessage=error.message;}
  finally{policyBusy=false;renderPolicy();}
};
$('reload').onclick=load;window.addEventListener('beforeunload',e=>{if((saved&&draft&&JSON.stringify(draft)!==JSON.stringify(saved.selection))||globalDirty()||policyDirty()){e.preventDefault();e.returnValue=''}});
const approvalOnly=APPROVALS_ONLY;
if(approvalOnly){
  document.querySelector('header h1').textContent='Pending approvals';
  document.querySelector('header p').textContent='Review each exact request independently.';
  for(const section of document.querySelectorAll('main > section:not(#approvals-section),main > #editor,main > #message,main > #reload'))section.hidden=true;
  loadApprovals();
}else{loadApprovals();load();loadGlobals();loadHooks();buildPolicyForm();loadPolicy();}
</script></body></html>`;

export async function startLocalProjectSettings(rootInput, runningAccess, listApprovals = () => [], {approvalOnly=false} = {}) {
  const root=canonical(rootInput);
  const rootIdentity=directoryIdentity(root);
  // Runtime roots are display/import candidates only, never implicit saved grants.
  const running=runningAccess && Array.isArray(runningAccess.allowedRoots) ? {profile:runningAccess.accessProfile??'unknown',projects:[...new Set(runningAccess.allowedRoots.filter(dir=>isFullyQualifiedNativePath(dir)&&!samePath(dir,root)))]} : null;
  const key=randomBytes(32).toString('hex');
  const nonce=randomBytes(16).toString('hex');
  const expires=Date.now()+30*60_000;
  let pending=null;
  let base;
  function assertPrimaryIdentity() {
    try { if(directoryIdentity(root)===rootIdentity)return; } catch { /* unavailable is not the reviewed directory */ }
    fail('Primary workspace identity changed or is unavailable. Reopen the launcher.',409);
  }
  function state() {
    assertPrimaryIdentity();
    const profile=readWorkspaceProfile(root);
    return {root,platform:process.platform,running,revision:revision(profile),needsUnrestrictedReview:profile.accessProfile==='unrestricted'&&profile.unrestrictedHostAccess!==true,selection:{profile:profile.accessProfile??'',projects:profile.allowedRoots??[],runtime:runtimeSelection(profile)}};
  }
  function validate(body) {
    assertPrimaryIdentity();
    const current=readWorkspaceProfile(root);
    if(body.revision!==revision(current))fail('Saved settings changed. Reload and review again.',409);
    if(!profiles.includes(body.profile) && !(body.profile===''&&!current.accessProfile))fail('Invalid access profile.');
    const projects=directories(body.projects,root,current);
    if(Object.hasOwn(body,'hosts'))fail('Legacy directory-scope review is no longer supported. Reload the local editor.');
    if(body.profile==='unrestricted'&&body.unrestrictedHostAccess!==true)fail('Review native filesystem access explicitly.');
    return {profile:body.profile,projects,unrestrictedHostAccess:body.profile==='unrestricted',runtime:validateRuntime(body.runtime,current)};
  }
  function send(res,status,value){res.writeHead(status,{'Content-Type':'application/json; charset=utf-8'});res.end(JSON.stringify(value))}
  const server=http.createServer({requestTimeout:10000,headersTimeout:5000,maxHeaderSize:8192},async(req,res)=>{
    res.setHeader('Cache-Control','no-store');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('X-Frame-Options','DENY');
    res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'");
    try {
      if(req.headers.host!==new URL(base).host || req.socket.remoteAddress!=='127.0.0.1')fail('Local listener only.',403);
      if(Date.now()>expires)fail('Local operator session expired.',401);
      const url=new URL(req.url,base);
      if(req.method==='GET'&&url.pathname==='/'){res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'});res.end(page.replaceAll('NONCE',nonce).replace('APPROVALS_ONLY',String(approvalOnly)));return;}
      const supplied=Buffer.from(req.headers.authorization??'');
      const expected=Buffer.from('Bearer '+key);
      if(supplied.length!==expected.length || !timingSafeEqual(supplied,expected))fail('Local operator authentication required.',401);
      if(req.headers.origin&&req.headers.origin!==base)fail('Untrusted browser origin.',403);
      if(req.method==='GET'&&url.pathname==='/api/approvals'){assertPrimaryIdentity();send(res,200,{requests:listApprovals()});return;}
      if(approvalOnly)fail('Not found.',404);
      if(req.method==='GET'&&url.pathname==='/api/state'){send(res,200,state());return;}
      if(req.method==='GET'&&url.pathname==='/api/global'){const {revision,selection}=globalPreferences();send(res,200,{revision,selection});return;}
      if(req.method==='GET'&&url.pathname==='/api/locations'){
        assertPrimaryIdentity();
        const current=readWorkspaceProfile(root);
        const candidates=process.platform==='win32'?Array.from({length:26},(_,i)=>String.fromCharCode(65+i)+':'+path.sep):[path.parse(root).root];
        const locations=[];
        for(const candidate of [...candidates,os.homedir(),path.dirname(root),root]){
          try{const dir=canonical(candidate);if(!protectedDirectory(dir,current)&&!locations.some(item=>samePath(item.path,dir)))locations.push({name:dir,path:dir});}catch{/* unavailable location */}
        }
        send(res,200,{locations});return;
      }
      if(req.method==='GET'&&url.pathname==='/api/folders'){
        assertPrimaryIdentity();
        const current=readWorkspaceProfile(root), dir=canonical(url.searchParams.get('path')??root);
        if(protectedDirectory(dir,current))fail('Protected directory cannot be browsed.');
        const result=[];let truncated=false,seen=0;const handle=fs.opendirSync(dir);
        try{for(let entry;(entry=handle.readSync())!==null;){if(++seen>5000||result.length>=200){truncated=true;break;}if(entry.isDirectory()&&!entry.isSymbolicLink()){const candidate=path.join(dir,entry.name);if(!protectedDirectory(candidate,current))result.push({name:entry.name,path:candidate});}}}finally{handle.closeSync()}
        result.sort((a,b)=>a.name.localeCompare(b.name));
        send(res,200,{path:dir,parent:path.dirname(dir)===dir?null:path.dirname(dir),driveRoot:path.parse(dir).root,home:os.homedir(),directories:result,truncated});return;
      }
      if(req.method==='GET'&&url.pathname==='/api/hooks'){
        assertPrimaryIdentity();
        const commands=hooksCommands(root);
        const [project,global]=await Promise.all([
          hooksCliJson(['hooks','project','list','--root',root,'--json']),
          hooksCliJson(['hooks','global','list','--json'])
        ]);
        send(res,200,{project,global,...commands});return;
      }
      if(req.method==='GET'&&url.pathname==='/api/policy'){
        assertPrimaryIdentity();
        const snapshot=readPolicySnapshot(root);
        // Surface the same verdict a save would receive: a file the form can
        // render can still be rejected by the packaged validator (apply-time
        // ceilings), so the operator sees the true state before editing.
        const verdict=snapshot.exists?await policyValidate(root):null;
        send(res,200,{revision:snapshot.revision,exists:snapshot.exists,raw:snapshot.raw,bytes:snapshot.bytes.length,...(verdict?{valid:verdict.ok===true}:{}),...(verdict&&!verdict.ok?{invalidReason:verdict.error}:{})});return;
      }
      if(req.method!=='POST'||req.headers.origin!==base||!/^application\/json(?:;|$)/i.test(req.headers['content-type']??''))fail('Invalid local request.',403);
      const body=await readBody(req,url.pathname==='/api/policy'?POLICY_BODY_LIMIT:BODY_LIMIT);
      if(!body||typeof body!=='object'||Array.isArray(body))fail('Invalid request.');
      if(url.pathname==='/api/global'){
        const current=globalPreferences();
        if(body.revision!==current.revision)fail('Global preferences changed. Reopen settings before saving.',409);
        if(typeof body.autoUpdateEnabled!=='boolean'||typeof body.localServiceProbeEnabled!=='boolean'||typeof body.scriptExecutionApprovalEnabled!=='boolean')fail('Invalid global preferences.');
        updateSettingsJson(current.file, raw=>{
          if(revision(raw??{})!==body.revision)throw new SettingsConflictError('Global preferences changed. Reload before saving.');
          return {...raw,autoUpdateEnabled:body.autoUpdateEnabled,localServiceProbeEnabled:body.localServiceProbeEnabled,scriptExecutionApprovalEnabled:body.scriptExecutionApprovalEnabled};
        });
        send(res,200,{saved:true});return;
      }
      if(url.pathname==='/api/review'){
        const selection=validate(body);pending={id:randomBytes(16).toString('hex'),selection,identities:reviewIdentities(selection,readWorkspaceProfile(root)),revision:body.revision,expires:Date.now()+120000};
        send(res,200,{id:pending.id,selection});return;
      }
      if(url.pathname==='/api/save'){
        const review=pending;
        if(!review||review.id!==body.id)fail('Review is no longer current. Review the changes again.',409);
        pending=null;
        if(review.expires<Date.now())fail('Review expired. Review the changes again.',409);
        const selection=validate({revision:review.revision,...review.selection});
        if(JSON.stringify(selection)!==JSON.stringify(review.selection)||JSON.stringify(reviewIdentities(selection,readWorkspaceProfile(root)))!==JSON.stringify(review.identities))fail('Directory or executable identity changed. Review again.',409);
        const existing=readWorkspaceProfile(root);
        if(revision(existing)!==review.revision)throw new SettingsConflictError();
        const {updatedAt,profilePath,allowedRoots,hostScopeRoots,unrestrictedHostAccess,accessProfile,bashRuntime,bashExecutable,gitExecutable,...rest}=existing;
        const next={...rest,...(selection.profile?{accessProfile:selection.profile}:{}),...(selection.projects.length?{allowedRoots:selection.projects}:{}),...(selection.unrestrictedHostAccess?{unrestrictedHostAccess:true}:{}),...(selection.profile==='safe'&&existing.bash==='full'?{bash:'safe'}:{}),...(selection.runtime.bashRuntime!=='auto'?{bashRuntime:selection.runtime.bashRuntime}:{}),...(selection.runtime.bashExecutable?{bashExecutable:selection.runtime.bashExecutable}:{}),...(selection.runtime.gitExecutable?{gitExecutable:selection.runtime.gitExecutable}:{})};
        saveWorkspaceProfile(root,next,existing);
        send(res,200,{saved:true});return;
      }
      if(url.pathname==='/api/hooks/project'){
        assertPrimaryIdentity();
        if(typeof body.id!=='string'||!HOOK_ID.test(body.id)||typeof body.enabled!=='boolean')fail('Invalid hook switch request.');
        const set=await hooksCli(['hooks','project','set-hook','--root',root,'--id',body.id,body.enabled?'--on':'--off']);
        if(!set.ok)fail('Hook switch failed: '+set.error,502);
        const list=await hooksCliJson(['hooks','project','list','--root',root,'--json']);
        send(res,200,{saved:true,project:list});return;
      }
      if(url.pathname==='/api/hooks/global'){
        if(typeof body.enabled!=='boolean')fail('Invalid staged-commit safety request.');
        const set=await hooksCli(['hooks','global','set','--staged-commit-safety',body.enabled?'on':'off']);
        if(!set.ok)fail('Staged-commit safety switch failed: '+set.error,502);
        const list=await hooksCliJson(['hooks','global','list','--json']);
        send(res,200,{saved:true,global:list});return;
      }
      if(url.pathname==='/api/policy'){
        assertPrimaryIdentity();
        if(typeof body.revision!=='string'||typeof body.expectExists!=='boolean'||typeof body.text!=='string')fail('Invalid policy save request.');
        const file=path.join(root,WORKSPACE_POLICY_FILE);
        const current=readPolicySnapshot(root);
        if(current.exists){
          if(!body.expectExists||current.revision!==body.revision)fail('The policy file changed elsewhere. Reload and try again.',409);
        }else if(body.expectExists||body.revision!==current.revision)fail('The policy file changed elsewhere. Reload and try again.',409);
        const payload=Buffer.from(body.text,'utf8');
        if(payload.length>MAX_WORKSPACE_POLICY_BYTES)fail('The policy document is too large; limit is '+MAX_WORKSPACE_POLICY_BYTES+' bytes.',413);
        try{JSON.parse(body.text);}catch(error){fail('The policy document is not valid JSON: '+String(error instanceof Error?error.message:error).replace(/\s+/g,' ').trim().slice(0,300));}
        // Re-verify the on-disk identity immediately before writing so an
        // independent edit between snapshot and write is refused, not clobbered.
        const fresh=readPolicySnapshot(root);
        if(fresh.revision!==current.revision)fail('The policy file changed elsewhere. Reload and try again.',409);
        let postWriteIdentity='';
        try{
          fs.writeFileSync(file,payload);
          const written=fs.lstatSync(file,{bigint:true});
          if(written.isSymbolicLink()||!written.isFile())fail('The policy file was replaced while saving.',409);
          postWriteIdentity=policyIdentityOf(written);
        }catch(error){if(error&&error.status)throw error;fail('The policy document could not be written.');}
        const verdict=await policyValidate(root);
        if(!verdict.ok){
          let unrestored='';
          // The restore rewrites the snapshot bytes while the written identity
          // still matches, so a same-file in-place edit racing inside the
          // validation window is superseded; replacement-type changes fail the
          // identity check and are left untouched for the operator to review.
          try{
            const stat=fs.lstatSync(file,{bigint:true});
            if(stat.isFile()&&!stat.isSymbolicLink()&&policyIdentityOf(stat)===postWriteIdentity){
              if(current.exists)fs.writeFileSync(file,current.bytes);
              else fs.unlinkSync(file);
            }else unrestored=' The previous policy file could not be restored; review it in a terminal.';
          }catch{unrestored=' The previous policy file could not be restored; review it in a terminal.';}
          fail('Policy validation failed: '+verdict.error+unrestored,400);
        }
        send(res,200,{saved:true,version:verdict.version});return;
      }
      if(url.pathname==='/api/policy/remove'){
        assertPrimaryIdentity();
        if(typeof body.revision!=='string')fail('Invalid policy removal request.');
        const file=path.join(root,WORKSPACE_POLICY_FILE);
        const current=readPolicySnapshot(root);
        if(!current.exists)fail('The policy file is already absent.',409);
        if(current.revision!==body.revision)fail('The policy file changed elsewhere. Reload and try again.',409);
        // Re-read immediately before the unlink so a concurrent replacement
        // or in-place edit cannot be removed under a stale snapshot (the same
        // immediate re-verify the save path performs before writing).
        const freshForRemove=readPolicySnapshot(root);
        if(!freshForRemove.exists||freshForRemove.revision!==current.revision)fail('The policy file changed elsewhere. Reload and try again.',409);
        try{fs.unlinkSync(file);}catch{fail('The policy file could not be removed.');}
        let gone=false;
        try{fs.lstatSync(file,{bigint:true});}catch(error){gone=error.code==='ENOENT';}
        if(!gone)fail('The policy file could not be removed.');
        send(res,200,{removed:true});return;
      }
      fail('Not found.',404);
    }catch(error){send(res,error instanceof SettingsConflictError?409:error.status??400,{error:error instanceof Error?error.message:'Invalid request'});}
  });
  server.maxConnections=16;
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  base='http://127.0.0.1:'+server.address().port;
  server.unref();
  let closed=false;
  const close=()=>{if(closed)return;closed=true;clearTimeout(expiryTimer);pending=null;server.close();server.closeAllConnections();};
  const expiryTimer=setTimeout(close,Math.max(0,expires-Date.now()));expiryTimer.unref();
  return {url:base+'/#'+key,close};
}
