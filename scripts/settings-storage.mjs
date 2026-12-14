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
  let fd;
  try{fd=fs.openSync(file,'r');}
  catch(error){if(missing(error))throw new SettingsSnapshotConflict();throw error;}
  try {
    if(version(fs.fstatSync(fd,{bigint:true}))!==version(before))throw new SettingsSnapshotConflict();
    const bounded=Buffer.allocUnsafe(Number(before.size)+1);
    let length=0;
    while(length<bounded.length){const read=fs.readSync(fd,bounded,length,bounded.length-length,null);if(!read)break;length+=read;}
    if(length!==Number(before.size))throw new SettingsConflictError('Settings changed while reading; retry.');
    const bytes=bounded.subarray(0,length);
    const after=inspect(file);
    if(!after||version(after)!==version(before)||version(fs.fstatSync(fd,{bigint:true}))!==version(before))throw new SettingsSnapshotConflict();
    let value;
    try{value=JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes));}catch{throw new Error('Settings file is malformed; repair it locally before saving.');}
    if(!value||typeof value!=='object'||Array.isArray(value))throw new Error('Settings file must contain an object.');
    return {value,version:version(before)};
  } finally {fs.closeSync(fd);}
}
// Retry only consistent-read conflicts on the lock-free reader. The
// transaction's own compare-and-save continues to reject external edits.
class SettingsSnapshotConflict extends Error {
  constructor(){super('Settings changed while reading; retry.');this.name='SettingsSnapshotConflict';}
}
export function readSettingsJson(file) {
  let observed=false;
  return retryWindowsSharing(()=>{
    for(let attempt=1;;attempt++){
      try{
        const snapshot=readSnapshot(file);
        if(observed&&snapshot.version===null)throw new SettingsSnapshotConflict();
        return snapshot.value;
      }catch(error){
        if(!(error instanceof SettingsSnapshotConflict)||attempt>=5)throw error;
        observed=true;
        Atomics.wait(retryWait,0,0,25*attempt);
      }
    }
  });
}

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
  function assertOwned(name,owned,label){
    assertParent();
    const current=inspect(name);
    if(!current||identity(current)!==owned)throw new Error(label+' identity changed; retained for local review.');
  }
  function removeOwned(name,owned,label){
    retryWindowsSharing(()=>{assertOwned(name,owned,label);fs.unlinkSync(name);});
  }
  // Only a valid, stable record naming a provably dead PID is recoverable.
  // A fresh empty lock can inherit an old NTFS creation time, and a live
  // writer can be suspended before publishing its PID. Age never proves death.
  function deadLockSnapshot(){
    assertParent();
    let before,holder;
    try{
      before=inspect(lock);
      if(!before||before.size===0n||before.size>4096n)return null;
      const fd=fs.openSync(lock,'r');
      try{
        if(version(fs.fstatSync(fd,{bigint:true}))!==version(before))return null;
        const buffer=Buffer.alloc(Number(before.size)+1);
        let read=0;
        while(read<buffer.length){const count=fs.readSync(fd,buffer,read,buffer.length-read,null);if(!count)break;read+=count;}
        if(BigInt(read)!==before.size||version(fs.fstatSync(fd,{bigint:true}))!==version(before))return null;
        const after=inspect(lock);
        if(!after||version(after)!==version(before))return null;
        holder=JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(buffer.subarray(0,read)))?.pid;
      }finally{fs.closeSync(fd);}
    }catch{return null;}
    if(!Number.isInteger(holder)||holder<=0)return null;
    if(holder===process.pid)throw new SettingsConflictError('Settings save refused: the same process already holds this settings lock.');
    try{process.kill(holder,0);return null;}
    catch(error){return error?.code==='ESRCH'?version(before):null;}
  }
  function recoverAbandonedLock(){
    const candidate=deadLockSnapshot();
    if(!candidate)return;
    // Serialize cooperating reapers. Otherwise a second contender can unlink
    // the replacement lock after the first removes the dead owner's record.
    // An abandoned recovery claim is ambiguous and must be reviewed locally.
    const claim=lock+'.recover';
    let fd;
    try{fd=fs.openSync(claim,'wx',0o600);}
    catch(error){
      if(error?.code==='EEXIST'||(process.platform==='win32'&&WINDOWS_SHARING_RETRY_CODES.has(error?.code)))return;
      throw error;
    }
    let owned;
    try{
      try{
        owned=identity(fs.fstatSync(fd,{bigint:true}));
        fs.writeFileSync(fd,JSON.stringify({pid:process.pid,createdAt:new Date().toISOString()}));
        fs.fsyncSync(fd);
        owned=identity(fs.fstatSync(fd,{bigint:true}));
      }finally{fs.closeSync(fd);}
      assertOwned(claim,owned,'Settings recovery claim');
      if(deadLockSnapshot()!==candidate)return;
      assertOwned(claim,owned,'Settings recovery claim');
      const last=inspect(lock);
      if(last&&version(last)===candidate){
        try{fs.unlinkSync(lock);}
        catch(error){if(!missing(error)&&!(process.platform==='win32'&&WINDOWS_SHARING_RETRY_CODES.has(error?.code)))throw error;}
      }
    }finally{if(owned)removeOwned(claim,owned,'Settings recovery claim');}
  }
  let lockFd;
  const lockDeadline=performance.now()+5000;
  for(let attempt=0;;attempt++){
    assertParent();
    try{lockFd=fs.openSync(lock,'wx',0o600);break;}
    catch(error){
      if(error?.code!=='EEXIST'&&!(process.platform==='win32'&&WINDOWS_SHARING_RETRY_CODES.has(error?.code)))throw error;
      const remaining=lockDeadline-performance.now();
      if(attempt>=29||remaining<=0)throw new SettingsConflictError('Settings storage is busy or has an unverified lock. Retry after the other save finishes or review the lock locally.');
      if(error?.code==='EEXIST')recoverAbandonedLock();
      Atomics.wait(retryWait,0,0,Math.min(250,25*(attempt+1),remaining));
    }
  }
  let lockIdentity,temp,tempIdentity,primaryError;
  try {
    lockIdentity=identity(fs.fstatSync(lockFd,{bigint:true}));
    fs.writeFileSync(lockFd,JSON.stringify({pid:process.pid,createdAt:new Date().toISOString()}));
    fs.fsyncSync(lockFd);
    lockIdentity=identity(fs.fstatSync(lockFd,{bigint:true}));
    fs.closeSync(lockFd);lockFd=undefined;
    const before=retryWindowsSharing(()=>{
      assertOwned(lock,lockIdentity,'Settings lock');
      return readSnapshot(target);
    });
    const next=update(before.value);
    if(next===undefined)return;
    assertOwned(lock,lockIdentity,'Settings lock');
    const current=inspect(target);
    if((current?version(current):null)!==before.version)throw new SettingsConflictError();
    if(next===null){if(current)fs.unlinkSync(target);return;}
    const bytes=Buffer.from(JSON.stringify(next,null,2)+'\n','utf8');
    if(bytes.length>MAX_BYTES)throw new Error('Settings file exceeds the size limit.');
    temp=target+'.'+randomUUID()+'.tmp';
    const fd=fs.openSync(temp,'wx',0o600);
    try{
      tempIdentity=identity(fs.fstatSync(fd,{bigint:true}));
      fs.writeFileSync(fd,bytes);fs.fsyncSync(fd);
      tempIdentity=identity(fs.fstatSync(fd,{bigint:true}));
    }finally{fs.closeSync(fd);}
    // Windows scanners and other readers can briefly prevent replacement.
    // Revalidate on every retry, never overwrite an intervening external edit.
    retryWindowsSharing(()=>{
      assertOwned(lock,lockIdentity,'Settings lock');assertOwned(temp,tempIdentity,'Settings temporary file');
      const last=inspect(target);
      if((last?version(last):null)!==before.version)throw new SettingsConflictError();
      fs.renameSync(temp,target);temp=undefined;
    });
  } catch(error){
    primaryError=error;
    throw error;
  } finally {
    const cleanupErrors=[];
    const cleanup=operation=>{try{operation();}catch(error){cleanupErrors.push(error);}};
    if(lockFd!==undefined)cleanup(()=>fs.closeSync(lockFd));
    if(temp&&tempIdentity)cleanup(()=>removeOwned(temp,tempIdentity,'Settings temporary file'));
    if(lockIdentity)cleanup(()=>removeOwned(lock,lockIdentity,'Settings lock'));
    if(cleanupErrors.length){
      if(primaryError instanceof Error){
        primaryError.cause??=new AggregateError(cleanupErrors,'Settings cleanup failed; retained for local review.');
      }else{throw new AggregateError(cleanupErrors,'Settings cleanup failed; retained for local review.');}
    }
  }
}
