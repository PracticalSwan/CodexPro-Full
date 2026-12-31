import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { recordedProcessState } from './process-identity.mjs';

const REPO = 'https://github.com/PracticalSwan/CodexPro-Full';
// Discover strictly newer stable releases independently of the GitHub Latest designation.
const RELEASES = 'https://api.github.com/repos/PracticalSwan/CodexPro-Full/releases?per_page=30';
const HOSTS = new Set(['github.com','api.github.com','release-assets.githubusercontent.com','objects.githubusercontent.com']);
const PACKAGE = 'codexpro-full';
const LOCK = '.codexpro-full-update.lock';

function semver(value) {
  if (typeof value !== 'string' || !/^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$/.test(value)) return null;
  return value.split('.').map(Number);
}

export function autoUpdateEnabled(userHome) {
  try {
    const value = JSON.parse(fs.readFileSync(path.join(userHome,'user-preferences.json'),'utf8'));
    if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
    return value.autoUpdateEnabled === undefined || value.autoUpdateEnabled === true;
  } catch (error) { return error?.code === 'ENOENT'; }
}

export function selectRelease(release,current) {
  const installed=semver(current);
  if (!installed) throw Error('Installed version is not a supported numeric release.');
  if (release?.draft !== false || release?.prerelease !== false) return null;
  const version=typeof release.tag_name==='string' && release.tag_name.startsWith('v') ? release.tag_name.slice(1) : '';
  const target=semver(version);
  if (!target) throw Error('Invalid stable release tag.');
  const first=target.findIndex((n,i)=>n!==installed[i]);
  if (first<0 || target[first]<installed[first]) return null;
  const file=PACKAGE+'-'+version+'.tgz';
  const url=REPO+'/releases/download/v'+version+'/'+file;
  for (const [name,expected] of [[file,url],[file+'.sha256',url+'.sha256']]) {
    const matches=Array.isArray(release.assets)?release.assets.filter(a=>a?.name===name):[];
    if (matches.length!==1 || matches[0].browser_download_url!==expected) throw Error('Missing or unexpected release asset.');
  }
  const digest=release.assets.find(a=>a.name===file).digest;
  if (digest!=null && !/^sha256:[a-f0-9]{64}$/i.test(digest)) throw Error('Unsupported release asset digest.');
  return {version,file,url,checksumUrl:url+'.sha256',digest:digest?.slice(7).toLowerCase()};
}

export function selectNewestRelease(releases,current) {
  if (!Array.isArray(releases) || releases.length > 30) throw Error('Invalid release list.');
  const eligible=releases.filter(item=>item?.draft===false && item?.prerelease===false && typeof item.tag_name==='string' && item.tag_name.startsWith('v') && semver(item.tag_name.slice(1)));
  eligible.sort((a,b)=>{
    const av=semver(a.tag_name.slice(1)),bv=semver(b.tag_name.slice(1));
    for(let i=0;i<3;i++) if(av[i]!==bv[i]) return bv[i]-av[i];
    return 0;
  });
  return eligible.length ? selectRelease(eligible[0],current) : null;
}

export function verifyReleaseBytes(release,bytes,sidecar) {
  const fields=sidecar.toString('utf8').trim().split(/[ \t]+/);
  if (fields.length!==2 || !/^[a-f0-9]{64}$/i.test(fields[0]) || fields[1].replace(/^\*/,'')!==release.file) throw Error('Invalid release checksum sidecar.');
  const sha=createHash('sha256').update(bytes).digest('hex');
  if (sha!==fields[0].toLowerCase() || (release.digest && sha!==release.digest)) throw Error('Release checksum mismatch.');
  return sha;
}

async function readRemote(value,maxBytes,timeoutMs) {
  const signal=AbortSignal.timeout(timeoutMs);
  let url=new URL(value);
  for (let redirects=0;redirects<=4;redirects++) {
    if (url.protocol!=='https:' || url.username || url.password || url.port || !HOSTS.has(url.hostname)) throw Error('Unexpected release download origin.');
    const response=await fetch(url,{redirect:'manual',credentials:'omit',signal,headers:{'User-Agent':'CodexPro-Full-auto-update','Accept':url.hostname==='api.github.com'?'application/vnd.github+json':'application/octet-stream'}});
    if ([301,302,303,307,308].includes(response.status)) {
      const next=response.headers.get('location');
      await response.body?.cancel();
      if (!next) throw Error('Release redirect missing destination.');
      url=new URL(next,url); continue;
    }
    if (!response.ok || !response.body) throw Error('Release request returned HTTP '+response.status+'.');
    const declared=Number(response.headers.get('content-length')||0);
    if (declared>maxBytes) {await response.body.cancel();throw Error('Release response exceeds size limit.');}
    const chunks=[];let total=0;
    for await (const chunk of response.body) {
      total+=chunk.length;
      if (total>maxBytes) throw Error('Release response exceeds size limit.');
      chunks.push(Buffer.from(chunk));
    }
    return Buffer.concat(chunks,total);
  }
  throw Error('Too many release redirects.');
}

function npm(args,timeout) {
  const cli=path.join(path.dirname(process.execPath),'node_modules','npm','bin','npm-cli.js');
  const win=process.platform==='win32';
  if (win && !fs.existsSync(cli)) throw Error('Matching Node npm CLI not found.');
  const result=spawnSync(win?process.execPath:'npm',win?[cli,...args]:args,{cwd:os.homedir(),encoding:'utf8',timeout,maxBuffer:2*1024*1024,windowsHide:true});
  // Do not forward npm output: it may include local paths or configuration.
  if (result.error || result.status!==0) throw Error('npm '+args[0]+' did not complete successfully.');
  return result.stdout.trim();
}

function samePath(a,b) {
  const real=p=>fs.realpathSync.native(p);
  const x=real(a),y=real(b);
  return process.platform==='win32'?x.toLowerCase()===y.toLowerCase():x===y;
}

// Bare PID liveness is not evidence of an active runtime: Windows reuses PIDs
// aggressively, records survive crash/kill/reboot ("never delete on read"), so
// a dead runtime's reused PID would defer the auto-update forever. Verify the
// recorded start identity like the launcher's own runtime checks; an
// unverifiable instance still defers fail-closed. Busy probes return the
// blocking processes so a deferred update can name them.
function recordBusyEntry(record) {
  for (const [pid,key] of [[record.pid,record.pidStartKey],[record.runtimePid,record.runtimePidStartKey]]) {
    if (!Number.isSafeInteger(pid) || pid<=0) continue;
    const state=recordedProcessState(pid,key);
    if (state==='live' || state==='unknown') return {pid,state};
  }
  return null;
}

const BLOCKER_CAP=8;
function labelText(value,limit) {
  let label='';
  for (const character of value) {
    const escaped=/[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/u.test(character)
      ? '\\u'+character.codePointAt(0).toString(16).padStart(4,'0') : character;
    if (label.length+escaped.length>limit) break;
    label+=escaped;
  }
  return label;
}
const recordStem=name=>labelText(name.replace(/\.json$/i,''),24);

export function recordsBusyDetail(home) {
  const dir=path.join(home,'runtime');
  let entries;
  try {entries=fs.readdirSync(dir,{withFileTypes:true});} catch(error) {if(error?.code==='ENOENT')return {busy:false,blockers:[]};throw error;}
  const blockers=[];
  let busy=false;
  for (const entry of entries) {
    if (!entry.name.endsWith('.json')) continue;
    if (!entry.isFile()) {busy=true;if(blockers.length<BLOCKER_CAP)blockers.push(`unreadable runtime entry ${recordStem(entry.name)}`);continue;}
    let record;
    try {record=JSON.parse(fs.readFileSync(path.join(dir,entry.name),'utf8'));}
    catch {busy=true;if(blockers.length<BLOCKER_CAP)blockers.push(`unverifiable runtime record ${recordStem(entry.name)}`);continue;}
    if (!record || typeof record!=='object' || !Number.isSafeInteger(record.pid) || record.pid<=0) {busy=true;if(blockers.length<BLOCKER_CAP)blockers.push(`unverifiable runtime record ${recordStem(entry.name)}`);continue;}
    const active=recordBusyEntry(record);
    if (active) {
      busy=true;
      if (blockers.length<BLOCKER_CAP) {
        const folder=typeof record.root==='string'?path.basename(record.root):'';
        const root=folder?`, root ${labelText(folder,40)}`:'';
        blockers.push(`active runtime (record ${recordStem(entry.name)}, pid ${active.pid}${active.state==='unknown'?', identity unverifiable':''}${root})`);
      }
    }
  }
  return {busy,blockers};
}

export function recordsBusy(home) {return recordsBusyDetail(home).busy;}

export function runtimeBusyDetail(userHome) {
  // Both the standard home and an explicit alternate home are inspected. A
  // busy record still short-circuits before the process inventory, keeping
  // the plain census's skip and fail-closed behavior intact.
  for (const home of new Set([userHome,path.join(os.homedir(),'.codexpro')])) {
    const records=recordsBusyDetail(home);
    if (records.busy) return {busy:true,blockers:records.blockers};
  }
  return processInventoryBusyDetail();
}

export function runtimeBusy(userHome) {return runtimeBusyDetail(userHome).busy;}

export function processInventoryBusyDetail() {
  // Cover alternate-home, startup-in-progress and direct stdio/HTTP processes.
  // Unknown process inventory or inaccessible Node command lines defer updating.
  const win=process.platform==='win32';
  const command="[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); Get-CimInstance Win32_Process -ErrorAction Stop -Filter \"Name = 'node.exe' OR Name = 'nodejs.exe'\" | Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress";
  const result=spawnSync(win?'powershell.exe':'ps',win?['-NoProfile','-NonInteractive','-Command',command]:['-eo','pid=,comm=,args='],{encoding:'utf8',timeout:5000,maxBuffer:8*1024*1024,windowsHide:true});
  if(result.error || result.status!==0)throw Error('Process inventory unavailable.');
  return inventoryBusyDetailFromCapture(result.stdout, process.platform, process.pid);
}

export function processInventoryBusy() {return processInventoryBusyDetail().busy;}

// The OS capture is kept separate from the decision so each supported
// platform's process-name and unavailable-command-line cases can be tested.
function parseInventoryCapture(text, platform, currentPid) {
  let entries;
  if(platform==='win32') {const parsed=JSON.parse(text.trim()||'[]');entries=Array.isArray(parsed)?parsed:[parsed];}
  else entries=text.split(/\r?\n/)
    .map(line=>line.match(/^\s*(\d+)\s+(\S+)(?:\s+(.*))?$/))
    // Linux comm can report the runtime's main-thread name instead of node.
    // An unreadable candidate command line (including ps's bracket fallback)
    // must defer the update, not silently erase a possible live runtime.
    .filter(m=>m&&/^(?:node|nodejs|MainThread|node-MainThread|codexpro(?:-mcp(?:-http)?)?)$/i.test(path.basename(m[2])))
    .map(m=>{
      const commandLine=m[3]?.trim();
      return {ProcessId:Number(m[1]),CommandLine:!commandLine||/^\[[^\]]+\](?:\s+<defunct>)?$/.test(commandLine)?null:commandLine};
    });
  if(!entries.some(entry=>Number(entry.ProcessId)===currentPid))throw Error('Incomplete process inventory.');
  return entries;
}

const BUSY_COMMAND_LINE=/(?:codexpro[-_ ]?full|codexpro)[\\/](?:scripts[\\/]codexpro\.mjs|dist[\\/](?:http|stdio)\.js)|(?:^|[\s\\/])codexpro(?:-mcp(?:-http)?|\.mjs)?(?:[\s"'$]|$)/i;
const BUSY_SCRIPT_COMMAND_LINE=/[\\/]scripts[\\/]codexpro\.mjs(?:[\s"']|$)/i;

function inventoryBlockerLabel(entry) {
  if (!entry.CommandLine) return 'node process with unavailable command line';
  if (/dist[\\/]stdio\.js/i.test(entry.CommandLine)) return 'stdio connector';
  if (/dist[\\/]http\.js/i.test(entry.CommandLine)) return 'HTTP bridge process';
  return 'CodexPro process';
}

export function inventoryBusyDetailFromCapture(text, platform, currentPid) {
  const blockers=[];
  for (const entry of parseInventoryCapture(text, platform, currentPid)) {
    if (Number(entry.ProcessId)===currentPid) continue;
    if (!entry.CommandLine || BUSY_COMMAND_LINE.test(entry.CommandLine) || BUSY_SCRIPT_COMMAND_LINE.test(entry.CommandLine)) {
      blockers.push(`${inventoryBlockerLabel(entry)} (pid ${Number(entry.ProcessId)})`);
      if (blockers.length>=BLOCKER_CAP) break;
    }
  }
  return {busy:blockers.length>0,blockers};
}

export function inventoryBusyFromCapture(text, platform, currentPid) {return inventoryBusyDetailFromCapture(text, platform, currentPid).busy;}

function installedIdentity(packageRoot) {
  const manifest=JSON.parse(fs.readFileSync(path.join(packageRoot,'package.json'),'utf8'));
  const meta=JSON.parse(fs.readFileSync(path.join(packageRoot,'dist','build-metadata.json'),'utf8'));
  if(meta.packageName!==manifest.name || meta.version!==manifest.version)throw Error('Installed build metadata does not match package.');
  return {packageName:manifest.name,version:manifest.version,channel:meta.channel,revision:meta.revision};
}

function sameBuildIdentity(a,b) {
  return a.packageName===b.packageName && a.version===b.version && a.channel===b.channel && a.revision===b.revision;
}

function removeOwnedFile(file,identity) {
  const current=fs.lstatSync(file);
  if (!current.isFile() || current.isSymbolicLink() || current.dev!==identity.dev || current.ino!==identity.ino) throw Error('Update cleanup identity changed; retained evidence.');
  fs.unlinkSync(file);
}

export async function runAutoUpdate({packageRoot,userHome,enabled,deps={}}) {
  // An injected busy override replaces the whole census and keeps working
  // without blocker detail; inject busyDetail to exercise the named-blocker
  // reporting. Without an override both probes use the real census.
  const ownsBusy=Object.prototype.hasOwnProperty.call(deps,'busy');
  const io={globalRoot:()=>npm(['root','-g'],5000),busy:()=>runtimeBusy(userHome),busyDetail:ownsBusy?undefined:()=>runtimeBusyDetail(userHome),read:readRemote,preflight:file=>npm(['install','-g','--dry-run','--engine-strict=true','--force=false','--ignore-scripts','--no-audit','--no-fund',file],120000),install:file=>npm(['install','-g','--engine-strict=true','--force=false','--ignore-scripts','--no-audit','--no-fund',file],120000),identity:()=>installedIdentity(packageRoot),...deps};
  const probeBusy=()=>{if(typeof io.busyDetail==='function'){const detail=io.busyDetail();if(detail&&typeof detail.busy==='boolean')return {busy:detail.busy,blockers:Array.isArray(detail.blockers)?detail.blockers:[]};}return {busy:io.busy(),blockers:[]};};
  // Avoid invoking npm or networking for source trees and ordinary workspace launches.
  if (path.basename(packageRoot)!==PACKAGE || path.basename(path.dirname(packageRoot))!=='node_modules') return {state:'not_global'};
  const lock=path.join(path.dirname(packageRoot),LOCK);
  try {if(fs.lstatSync(packageRoot).isSymbolicLink())return {state:'not_global'};} catch(error){if(error?.code==='ENOENT')return {state:'not_global'};return {state:'unavailable'};}
  if(fs.existsSync(lock))return {state:'locked'};
  if(!enabled)return {state:'disabled'};
  let lockIdentity,scratch,scratchIdentity,archive,archiveIdentity,installStarted=false;
  let outcome;
  try {
    const globalRoot=io.globalRoot();
    if (!samePath(path.dirname(packageRoot),globalRoot)) return {state:'not_global'};
    try {
      const fd=fs.openSync(lock,'wx',0o600);
      try {lockIdentity=fs.fstatSync(fd);fs.writeFileSync(fd,JSON.stringify({pid:process.pid,createdAt:new Date().toISOString()}));}finally{fs.closeSync(fd);}
    }catch(error){if(error?.code==='EEXIST')return {state:'locked'};throw error;}
    // Availability is resolved before the busy defer: an installation that is
    // already latest stays quiet even while runtimes and connectors are
    // active. The busy re-checks below still guard the download and the
    // replacement itself, so nothing is ever installed over a live runtime.
    const current=io.identity();
    if(current.packageName!==PACKAGE || !semver(current.version) || !['release','main'].includes(current.channel) || !/^[a-f0-9]{40,64}$/i.test(current.revision||'')) throw Error('Unverified installed build identity.');
    const releases=JSON.parse((await io.read(RELEASES,2*1024*1024,5000)).toString('utf8'));
    const release=selectNewestRelease(releases,current.version);
    const deferredWith=extra=>({state:'deferred',pendingVersion:release.version,...extra});
    const busyDeferral=probe=>probe.busy?deferredWith(probe.blockers.length?{blockers:probe.blockers}:{}):null;
    const raceDeferral=(moved,changed,off)=>deferredWith({reason:off?'the auto-update preference was disabled during the update':changed?'the installed build identity changed during the update':'the global installation location changed during the update'});
    if(!release) outcome={state:'current'};
    else {
      const busy=busyDeferral(probeBusy());
      if(busy) outcome=busy;
      else {
        const [bytes,sidecar]=await Promise.all([io.read(release.url,32*1024*1024,20000),io.read(release.checksumUrl,4096,10000)]);
        const verifiedSha=verifyReleaseBytes(release,bytes,sidecar);
        // Recheck after downloading; never replace an installation with an active or uncertain runtime.
        const mid=busyDeferral(probeBusy());
        const changed=!sameBuildIdentity(io.identity(),current),off=!autoUpdateEnabled(userHome);
        if(mid) outcome=mid;
        else if(changed || off) outcome=raceDeferral(false,changed,off);
        else {
          scratch=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),'codexpro-auto-update-'));
          scratchIdentity=fs.lstatSync(scratch);
          archive=path.join(scratch,release.file);
          const fd=fs.openSync(archive,'wx',0o600);
          try {archiveIdentity=fs.fstatSync(fd);fs.writeFileSync(fd,bytes);}finally{fs.closeSync(fd);}
          // Reject unsupported engines and failed dependency resolution before package replacement.
          io.preflight(archive);
          // Revalidate immediately before invoking npm and refuse changed preference or ownership.
          const pre=busyDeferral(probeBusy());
          const moved=!samePath(path.dirname(packageRoot),io.globalRoot()),preChanged=!sameBuildIdentity(io.identity(),current),preOff=!autoUpdateEnabled(userHome);
          if(pre) outcome=pre;
          else if(moved || preChanged || preOff) outcome=raceDeferral(moved,preChanged,preOff);
          else {
            // Check the file identity and bytes again immediately before package replacement.
            const currentArchive=fs.lstatSync(archive);
            if(!currentArchive.isFile()||currentArchive.isSymbolicLink()||currentArchive.dev!==archiveIdentity.dev||currentArchive.ino!==archiveIdentity.ino||createHash('sha256').update(fs.readFileSync(archive)).digest('hex')!==verifiedSha)throw Error('Verified archive changed.');
            installStarted=true;io.install(archive);
            const actual=io.identity();
            if(actual.packageName!==PACKAGE || actual.version!==release.version || actual.channel!=='release' || !/^[a-f0-9]{40,64}$/i.test(actual.revision||'')) throw Error('Installed release identity could not be verified.');
            outcome={state:'updated',version:actual.version};
          }
        }
      }
    }
  } catch(error) {outcome={state:installStarted?'failed':'unavailable',reason:installStarted?'Installation or post-install verification failed.':'Update discovery or safety validation failed.'};}
  finally {
    try {
      if(archiveIdentity)removeOwnedFile(archive,archiveIdentity);
      if(scratchIdentity) {
        const now=fs.lstatSync(scratch);
        if(!now.isDirectory()||now.isSymbolicLink()||now.dev!==scratchIdentity.dev||now.ino!==scratchIdentity.ino)throw Error('Scratch identity changed.');
        fs.rmdirSync(scratch); // Empty, owned directory only; no recursive deletion.
      }
      // A failed package replacement leaves its lock as a fail-closed recovery marker.
      if(lockIdentity && !(installStarted && outcome?.state==='failed'))removeOwnedFile(lock,lockIdentity);
    } catch {outcome={state:'failed',reason:'Update cleanup could not be verified; retained evidence.'};}
  }
  return outcome;
}

// Single source of truth for the deferred status line so the named-blocker
// rendering is pinned by the suite without starting a runtime.
export function deferredUpdateMessage(outcome) {
  const prefix=outcome?.pendingVersion?`Auto-update deferred; update v${outcome.pendingVersion} not applied`:'Auto-update deferred';
  if(Array.isArray(outcome?.blockers) && outcome.blockers.length) {
    const shown=outcome.blockers.slice(0,5),more=outcome.blockers.length-shown.length;
    return `${prefix} - ${shown.join('; ')}${more>0?`; +${more} more`:''}. The update installs on a later start when these processes are stopped.`;
  }
  if(outcome?.reason) return `${prefix} - ${outcome.reason}.`;
  return `${prefix}; a runtime is active or update safety could not be established.`;
}
