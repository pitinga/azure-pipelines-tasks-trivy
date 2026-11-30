'use strict';
const {spawnSync,spawn}=require('node:child_process');
const fs=require('node:fs/promises'),assert=require('node:assert/strict');
const {contract}=require('../TrivyScan/index');
const {install}=require('../lib/installer');
const os=require('node:os'),path=require('node:path');
async function main(){
 const cache=await fs.mkdtemp(path.join(os.tmpdir(),'trivy-contract-'));
 try{
 let exe=process.argv[2];
 if(!exe){
  // Separate processes exercise real download, checksum, extraction, lock and reuse.
  const worker="require(process.argv[1]).install(process.argv[2],process.argv[3]).then(r=>console.log('INSTALL_RESULT '+JSON.stringify(r))).catch(e=>{console.error(e);process.exitCode=1;})";
  const run=()=>new Promise((resolve,reject)=>{
   const child=spawn(process.execPath,['-e',worker,require.resolve('../lib/installer'),contract.baseline,cache],{stdio:['ignore','pipe','pipe']});
   let out='',err='';
   child.stdout.on('data',b=>out+=b);
   child.stderr.on('data',b=>err+=b);
   child.once('error',reject);
   child.once('close',(code)=>{
    console.log(out);if(err)console.error(err);
    if(code!==0)return reject(Error('Concurrent installer failed: '+code));
    const row=out.split(/\r?\n/).find(line=>line.startsWith('INSTALL_RESULT '));
    if(!row)return reject(Error('Missing installer result'));
    try{resolve(JSON.parse(row.slice('INSTALL_RESULT '.length)));}catch(e){reject(e);}
   });
  });
  const settled=await Promise.allSettled([run(),run()]);
  const failure=settled.find(x=>x.status==='rejected');if(failure)throw failure.reason;
  const results=settled.map(x=>x.value);
  assert.equal(results.filter(r=>!r.cached).length,1,'only one download/install');
  assert.equal(results.filter(r=>r.cached).length,1,'one verified cache reuse');
  assert.equal(results[0].binary,results[1].binary);
  exe=results[0].binary;
  console.log('PASS: concurrent real installers share one verified installation');
 }
 const actual=new Set();
 for(const command of contract.commands){
  const r=spawnSync(exe,[...(command?command.split(' '):[]),'--help'],{encoding:'utf8',timeout:30000,maxBuffer:8*1024*1024});
  if(r.status!==0)throw Error('Help failed: '+command+' '+r.stderr);
  for(const m of String(r.stdout).matchAll(/^\s*(?:-[A-Za-z0-9],\s+)?--([a-z][a-z0-9-]*)(?:\s|=|$)/gm))actual.add(m[1]);
 }
 const expected=new Set(contract.flags.map(f=>f.flag));
 const missing=[...expected].filter(x=>!actual.has(x)),extra=[...actual].filter(x=>!expected.has(x));
 if(missing.length||extra.length)throw Error('Contract drift; missing='+missing.join(',')+' extra='+extra.join(','));
 console.log('PASS: '+expected.size+' native flags from Trivy '+contract.baseline);
 // Exercise the packaged scan handler with the real binary on every OS.
 const task=spawnSync(process.execPath,[path.resolve(__dirname,'../TrivyScan/index.js')],{encoding:'utf8',timeout:60000,env:{...process.env,TRIVY_PATH:exe,INPUT_COMMAND:'[]',INPUT_VERSION:'true',INPUT_WORKINGDIRECTORY:cache}});
 assert.equal(task.status,0,String(task.stdout)+String(task.stderr));
 assert.match(task.stdout,/Version:\s*\d+\.\d+\.\d+/i);
 console.log('PASS: real Trivy scan task handler');
 }finally{await fs.rm(cache,{recursive:true,force:true});}
}
main().catch(e=>{console.error(e.message);process.exitCode=1;});
