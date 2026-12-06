'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const {setTimeout:delay} = require('node:timers/promises');
const {withInstallLock} = require('../lib/installer');
const modulePath = require.resolve('../lib/installer');
async function fixture(t) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(),'trivy-lock-test-'));
  t.after(()=>fs.rm(dir,{recursive:true,force:true}));
  return path.join(dir,'0.76.2',process.platform+'-'+process.arch);
}
test('separate Node processes serialize installation and recheck shared cache', async t=>{
  const target=await fixture(t);
  const script=String.raw`
    const fs=require('node:fs/promises'),path=require('node:path');
    const {withInstallLock}=require(process.argv[1]);
    const target=process.argv[2];
    withInstallLock(target,async()=>{
      const trace=target+'.trace';
      const marker=target+'.complete';
      await fs.appendFile(trace,'enter\n');
      try { await fs.access(marker); }
      catch(e) {
        if(e.code!=='ENOENT')throw e;
        await fs.appendFile(trace,'install\n');
        await new Promise(r=>setTimeout(r,250));
        await fs.writeFile(marker,'verified');
      }
      await fs.appendFile(trace,'exit\n');
    },{timeoutMs:10000,pollMs:20}).catch(e=>{console.error(e);process.exitCode=1;});
  `;
  const children=Array.from({length:4},()=>spawn(process.execPath,['-e',script,modulePath,target],{stdio:'ignore'}));
  const results=await Promise.all(children.map(c=>once(c,'exit')));
  for(const [code,signal] of results)assert.deepEqual([code,signal],[0,null]);
  const trace=(await fs.readFile(target+'.trace','utf8')).trim().split('\n');
  assert.deepEqual(trace,['enter','install','exit','enter','exit','enter','exit','enter','exit']);
  await assert.rejects(fs.stat(target+'.install-lock'),{code:'ENOENT'});
});
test('lock is released after action throws and can be reused',async t=>{
 const target=await fixture(t);
 await assert.rejects(withInstallLock(target,async()=>{throw Error('injected failure');}),/injected failure/);
 await assert.rejects(fs.stat(target+'.install-lock'),{code:'ENOENT'});
 assert.equal(await withInstallLock(target,async()=>42),42);
});
test('timeout fails closed without stealing an active or orphaned lock',async t=>{
 const target=await fixture(t),lock=target+'.install-lock';
 await fs.mkdir(lock,{recursive:true});
 const original='{"pid":123,"hostname":"remote-host"}';
 await fs.writeFile(path.join(lock,'owner.json'),original);
 let called=false;
 await assert.rejects(withInstallLock(target,async()=>{called=true;},{timeoutMs:80,pollMs:10}),/Timed out waiting for installation lock/);
 assert.equal(called,false);
 assert.equal(await fs.readFile(path.join(lock,'owner.json'),'utf8'),original);
 await fs.rm(lock,{recursive:true});
 assert.equal(await withInstallLock(target,async()=>true),true);
});
test('independent versions do not block each other',async t=>{
 const target=await fixture(t),other=path.join(path.dirname(path.dirname(target)),'0.77.0',path.basename(target));
 let release,entered;
 const gate=new Promise(r=>release=r),ready=new Promise(r=>entered=r);
 const first=withInstallLock(target,async()=>{entered();await gate;});
 await ready;
 try{assert.equal(await withInstallLock(other,async()=>true,{timeoutMs:100,pollMs:10}),true);}
 finally{release();await first;}
});
test('unexpected non-directory lock is not deleted',async t=>{
 const target=await fixture(t);
 await fs.mkdir(path.dirname(target),{recursive:true});
 await fs.writeFile(target+'.install-lock','unexpected');
 await assert.rejects(withInstallLock(target,async()=>false),/Invalid Trivy installation lock/);
 assert.equal(await fs.readFile(target+'.install-lock','utf8'),'unexpected');
});

test('Windows transient mkdir EPERM retries exclusive creation, never bypasses the lock',{skip:process.platform!=='win32'},async t=>{
 const target=await fixture(t),lock=target+'.install-lock';
 const realMkdir=fs.mkdir.bind(fs);let attempts=0,entered=0;
 t.mock.method(fs,'mkdir',async(p,...args)=>{
  if(p===lock && ++attempts<=2)throw Object.assign(Error('transient delete-pending'),{code:'EPERM'});
  return realMkdir(p,...args);
 });
 await withInstallLock(target,async()=>{
  entered++;assert.equal(JSON.parse(await fs.readFile(path.join(lock,'owner.json'),'utf8')).pid,process.pid);
 },{timeoutMs:1000,pollMs:10});
 assert.equal(attempts,3);assert.equal(entered,1);
 await assert.rejects(fs.lstat(lock),{code:'ENOENT'});
});
test('Windows persistent mkdir EPERM fails closed without invoking the action',{skip:process.platform!=='win32'},async t=>{
 const target=await fixture(t),lock=target+'.install-lock';
 const realMkdir=fs.mkdir.bind(fs);
 t.mock.method(fs,'mkdir',async(p,...args)=>{
  if(p===lock)throw Object.assign(Error('permission denied'),{code:'EPERM'});
  return realMkdir(p,...args);
 });
 await assert.rejects(withInstallLock(target,()=>assert.fail('lock bypassed'),{timeoutMs:60,pollMs:10}),{code:'EPERM'});
 await assert.rejects(fs.lstat(lock),{code:'ENOENT'});
});
test('Windows EPERM on an existing owner waits and never steals the directory',{skip:process.platform!=='win32'},async t=>{
 const target=await fixture(t),lock=target+'.install-lock';
 await fs.mkdir(lock,{recursive:true});
 const owner=path.join(lock,'owner.json');await fs.writeFile(owner,'original-owner');
 const realMkdir=fs.mkdir.bind(fs);
 t.mock.method(fs,'mkdir',async(p,...args)=>{
  if(p===lock)throw Object.assign(Error('existing directory'),{code:'EPERM'});
  return realMkdir(p,...args);
 });
 await assert.rejects(withInstallLock(target,()=>assert.fail('lock stolen'),{timeoutMs:60,pollMs:10}),/waiting for installation lock/);
 assert.equal(await fs.readFile(owner,'utf8'),'original-owner');
});
test('Windows EPERM cannot disguise an invalid lock file',{skip:process.platform!=='win32'},async t=>{
 const target=await fixture(t),lock=target+'.install-lock';
 await fs.mkdir(path.dirname(target),{recursive:true});await fs.writeFile(lock,'invalid');
 const realMkdir=fs.mkdir.bind(fs);
 t.mock.method(fs,'mkdir',async(p,...args)=>{
  if(p===lock)throw Object.assign(Error('permission denied'),{code:'EPERM'});
  return realMkdir(p,...args);
 });
 await assert.rejects(withInstallLock(target,()=>assert.fail('invalid lock bypassed'),{timeoutMs:100,pollMs:10}),/Invalid/);
 assert.equal(await fs.readFile(lock,'utf8'),'invalid');
});

test('Windows ten concurrent processes keep exclusive installation lock',{skip:process.platform!=='win32'},async t=>{
 const target=await fixture(t);
 const script="const fs=require('node:fs/promises');require(process.argv[1]).withInstallLock(process.argv[2],async()=>{await fs.appendFile(process.argv[2]+'.trace','enter\\n');await new Promise(r=>setTimeout(r,25));await fs.appendFile(process.argv[2]+'.trace','exit\\n')},{timeoutMs:10000,pollMs:20}).catch(e=>{console.error(e);process.exitCode=1;})";
 const children=Array.from({length:10},()=>spawn(process.execPath,['-e',script,modulePath,target],{stdio:'inherit'}));
 for(const result of await Promise.all(children.map(p=>once(p,'exit'))))assert.deepEqual(result,[0,null]);
 assert.deepEqual((await fs.readFile(target+'.trace','utf8')).trim().split('\n'),Array.from({length:10},()=>['enter','exit']).flat());
});

test('Windows retries owned lock cleanup after transient EPERM',{skip:process.platform!=='win32'},async t=>{
 const target=await fixture(t),lock=target+'.install-lock',owner=path.join(lock,'owner.json');
 const unlink=fs.unlink.bind(fs),rmdir=fs.rmdir.bind(fs);let u=0,r=0;
 t.mock.method(fs,'unlink',async(p,...a)=>{if(p===owner&&++u<=2)throw Object.assign(Error('transient'),{code:'EPERM'});return unlink(p,...a);});
 t.mock.method(fs,'rmdir',async(p,...a)=>{if(p===lock&&++r<=2)throw Object.assign(Error('transient'),{code:'EPERM'});return rmdir(p,...a);});
 assert.equal(await withInstallLock(target,async()=>42,{pollMs:10}),42);
 assert.equal(u,3);assert.equal(r,3);await assert.rejects(fs.lstat(lock),{code:'ENOENT'});
});
test('Windows persistent cleanup denial preserves action error and leaves lock closed',{skip:process.platform!=='win32'},async t=>{
 const target=await fixture(t),lock=target+'.install-lock',rmdir=fs.rmdir.bind(fs);
 t.mock.method(fs,'rmdir',async(p,...a)=>{if(p===lock)throw Object.assign(Error('denied'),{code:'EPERM'});return rmdir(p,...a);});
 await assert.rejects(withInstallLock(target,async()=>{throw Error('original action error');},{cleanupTimeoutMs:50,pollMs:10}),/original action error; installation lock cleanup failed/);
 assert.ok((await fs.lstat(lock)).isDirectory());
 await assert.rejects(withInstallLock(target,()=>assert.fail('lock stolen'),{timeoutMs:40,pollMs:10}),/waiting for installation lock/);
});
test('cleanup never recursively removes unexpected lock contents',async t=>{
 const target=await fixture(t),lock=target+'.install-lock';
 await assert.rejects(withInstallLock(target,async()=>{await fs.writeFile(path.join(lock,'unexpected'),'retain');}),error=>['ENOTEMPTY','EEXIST'].includes(error.code));
 assert.equal(await fs.readFile(path.join(lock,'unexpected'),'utf8'),'retain');
});
