// Shared, synchronous settings persistence for the launcher, HTTP server and
// local operator editor. Short critical sections never execute user commands.
import fs from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';

const MAX_BYTES = 1024 * 1024;
const WINDOWS_SHARING_RETRY_CODES = new Set(['EPERM','EACCES','EBUSY']);
const retryWait = new Int32Array(new SharedArrayBuffer(4));
function retryWindowsSharing(operation) {
  const deadline=performance.now()+5000;
  for(let attempt=0;;attempt++){
    try{return operation();}
    catch(error){
      const remaining=deadline-performance.now();
      if(process.platform!=='win32'||!WINDOWS_SHARING_RETRY_CODES.has(error?.code)||attempt>=29||remaining<=0)throw error;
      Atomics.wait(retryWait,0,0,Math.min(250,25*(attempt+1),remaining));
    }
  }
}
const samePath = (a,b) => path.relative(a,b) === '';
const identity = (stat) => {
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1n || stat.ino === 0n) {
    throw new Error('Settings storage is not an independently owned regular file.');
  }
  return [stat.dev,stat.ino,stat.birthtimeNs].map(String).join(':');
};
const version = (stat) => [identity(stat),stat.size,stat.mtimeNs,stat.ctimeNs].map(String).join(':');
function missing(error) { return error?.code === 'ENOENT'; }
function inspect(file) {
  try {
    const stat=fs.lstatSync(file,{bigint:true});
    identity(stat);
    return stat;
  } catch(error) {
    if(missing(error))return null;
    throw error;
  }
}
function readSnapshot(file) {
  const before=inspect(file);
  if(!before)return {value:null,version:null};
  if(before.size>BigInt(MAX_BYTES))throw new Error('Settings file exceeds the size limit.');
  const fd=fs.openSync(file,'r');
  try {
    if(version(fs.fstatSync(fd,{bigint:true}))!==version(before))throw new Error('Settings changed while reading; retry.');
    const bounded=Buffer.allocUnsafe(Number(before.size)+1);
    let length=0;
    while(length<bounded.length){const read=fs.readSync(fd,bounded,length,bounded.length-length,null);if(!read)break;length+=read;}
    if(length!==Number(before.size))throw new SettingsConflictError('Settings changed while reading; retry.');
    const bytes=bounded.subarray(0,length);
    const after=inspect(file);
    if(!after||version(after)!==version(before)||version(fs.fstatSync(fd,{bigint:true}))!==version(before))throw new Error('Settings changed while reading; retry.');
    let value;
    try{value=JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes));}catch{throw new Error('Settings file is malformed; repair it locally before saving.');}
    if(!value||typeof value!=='object'||Array.isArray(value))throw new Error('Settings file must contain an object.');
    return {value,version:version(before)};
  } finally {fs.closeSync(fd);}
}
export function readSettingsJson(file) { return retryWindowsSharing(()=>readSnapshot(file)).value; }

// Lock contention is reported instead of stealing a lock with uncertain
// ownership. A crash can leave a lock; the operator must verify and recover it.
export class SettingsConflictError extends Error {
  constructor(message='Settings changed elsewhere. Reload before saving.') {super(message);this.name='SettingsConflictError';}
}
export function updateSettingsJson(file, update) {
  if(!path.isAbsolute(file))throw new Error('Settings storage requires an absolute path.');
  const logicalParent=path.dirname(file);
  fs.mkdirSync(logicalParent,{recursive:true,mode:0o700});
  const parent=fs.realpathSync.native(logicalParent);
  const parentStat=fs.statSync(parent,{bigint:true});
  if(!parentStat.isDirectory()||parentStat.ino===0n)throw new Error('Settings directory identity is unavailable.');
  const parentIdentity=[parentStat.dev,parentStat.ino,parentStat.birthtimeNs].map(String).join(':');
  const target=path.join(parent,path.basename(file));
  const lock=target+'.lock';
  function assertParent(){
    const current=fs.realpathSync.native(logicalParent);
    const stat=fs.statSync(current,{bigint:true});
    if(!samePath(current,parent)||[stat.dev,stat.ino,stat.birthtimeNs].map(String).join(':')!==parentIdentity)throw new Error('Settings directory identity changed.');
  }
  function assertOwned(name,owned){
    assertParent();
    const current=inspect(name);
    if(!current||identity(current)!==owned)throw new Error('Settings temporary file identity changed; retained for local review.');
  }
  function removeOwned(name,owned){assertOwned(name,owned);fs.unlinkSync(name);}
  let lockFd;
  {
    // A live writer holds the transaction lock only for milliseconds, but a
    // loaded host can stretch that hold; bounded waiting matches the
    // documented five-second sharing-retry contract so concurrent probes get
    // their truthful post-wait outcome. A lock left behind by a DEAD writer
    // (crashed or killed mid-save) is recovered: the holder pid recorded in
    // the lock is checked for liveness, and only a provably dead holder's
    // lock is removed — never a live writer's, never an in-process nested
    // acquisition, and only after re-verifying the exact inspected identity.
    const recoverAbandonedLock=()=>{
      let before;
      try{before=fs.lstatSync(lock,{bigint:true});}catch{return;}
      if(!before.isFile()||before.isSymbolicLink()||before.nlink!==1n||before.ino===0n||before.size>4096)return;
      // Bounded fd-based read: the fd's own stat is verified so a swap
      // between the lstat and the read cannot redirect or enlarge it.
      let body='';
      try{
        const fd=fs.openSync(lock,'r');
        try{
          const opened=fs.fstatSync(fd,{bigint:true});
          if(!opened.isFile()||opened.isSymbolicLink()||opened.ino!==before.ino||opened.size>before.size)return;
          const buffer=Buffer.alloc(4096);
          const read=fs.readSync(fd,buffer,0,4096,0);
          body=buffer.toString('utf8',0,read);
        }finally{fs.closeSync(fd);}
      }catch{return;}
      let pid=null;
      try{
        const parsed=JSON.parse(body);
        if(Number.isInteger(parsed?.pid)&&parsed.pid>0)pid=parsed.pid;
      }catch{}
      if(pid===null){
        // The holder may not have written its record yet: honor a short
        // grace before treating a record-less lock as abandoned.
        if(Date.now()-Number(before.birthtimeMs)<2000)return;
      }else if(pid===process.pid){
        // In-process nesting is a caller defect: fail fast instead of
        // spinning out the window with a misleading "other save" message.
        throw new SettingsConflictError('Settings save refused: the same process already holds this settings lock.');
      }else{
        try{process.kill(pid,0);return;}
        catch(error){if((error??{}).code!=='ESRCH')return;} // only a provably dead holder is recoverable; anything else is treated as live
      }
      let after;
      try{after=fs.lstatSync(lock,{bigint:true});}catch{return;}
      if(after.ino!==before.ino||after.dev!==before.dev||after.birthtimeNs!==before.birthtimeNs||after.size!==before.size)return;
      try{fs.unlinkSync(lock);}catch{}
    };
    const lockDeadline=performance.now()+5000;
    for(let attempt=0;;attempt++){
      try{lockFd=fs.openSync(lock,'wx',0o600);break;}
      catch(error){
        if(error?.code!=='EEXIST')throw error;
        const remaining=lockDeadline-performance.now();
        if(attempt>=29||remaining<=0)throw new SettingsConflictError('Settings storage is busy. Retry after the other save finishes.');
        recoverAbandonedLock();
        Atomics.wait(retryWait,0,0,Math.min(250,25*(attempt+1),remaining));
      }
    }
  }
  let lockIdentity,temp,tempIdentity;
  try {
    lockIdentity=identity(fs.fstatSync(lockFd,{bigint:true}));
    fs.writeFileSync(lockFd,JSON.stringify({pid:process.pid,createdAt:new Date().toISOString()}));
    fs.closeSync(lockFd);lockFd=undefined;
    const before=retryWindowsSharing(()=>{
      assertOwned(lock,lockIdentity);
      return readSnapshot(target);
    });
    const next=update(before.value);
    if(next===undefined)return;
    assertOwned(lock,lockIdentity);
    const current=inspect(target);
    if((current?version(current):null)!==before.version)throw new SettingsConflictError();
    if(next===null){if(current)fs.unlinkSync(target);return;}
    const bytes=Buffer.from(JSON.stringify(next,null,2)+'\n','utf8');
    if(bytes.length>MAX_BYTES)throw new Error('Settings file exceeds the size limit.');
    temp=target+'.'+randomUUID()+'.tmp';
    const fd=fs.openSync(temp,'wx',0o600);
    try{tempIdentity=identity(fs.fstatSync(fd,{bigint:true}));fs.writeFileSync(fd,bytes);fs.fsyncSync(fd);}
    finally{fs.closeSync(fd);}
    // Windows scanners and other readers can briefly prevent replacement.
    // Revalidate on every retry, never overwrite an intervening external edit.
    retryWindowsSharing(()=>{
      assertOwned(lock,lockIdentity);assertOwned(temp,tempIdentity);
      const last=inspect(target);
      if((last?version(last):null)!==before.version)throw new SettingsConflictError();
      fs.renameSync(temp,target);temp=undefined;
    });
  } finally {
    if(lockFd!==undefined)fs.closeSync(lockFd);
    try{if(temp&&tempIdentity)removeOwned(temp,tempIdentity);}
    finally{if(lockIdentity)removeOwned(lock,lockIdentity);}
  }
}
