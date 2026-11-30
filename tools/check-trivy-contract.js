'use strict';
const {spawnSync}=require('node:child_process');
const {contract}=require('../TrivyScan/index');
const {install}=require('../lib/installer');
const os=require('node:os'),path=require('node:path');
async function main(){
 const exe=process.argv[2]||(await install(contract.baseline,path.join(os.tmpdir(),'trivy-contract-cache'))).binary;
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
}
main().catch(e=>{console.error(e.message);process.exitCode=1;});
