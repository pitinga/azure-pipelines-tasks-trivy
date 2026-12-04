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
