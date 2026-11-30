'use strict';
const fs=require('node:fs'),path=require('node:path');
const {spawnSync}=require('node:child_process');
const ado=require('./lib/ado');
const {locateTrivy,execute}=require('./lib/cli');
const contract=require('./contract.json');
const native=new Map(contract.flags.map(f=>[f.name,f]));
const nameOf=s=>s.replace(/-([a-z])/g,(_,c)=>c.toUpperCase());
const flagOf=s=>s.replace(/[A-Z]/g,c=>'-'+c.toLowerCase());
function array(raw){
 if(!raw)return [];
 if(Array.isArray(raw))return raw.map(String);
 if(String(raw).trim().startsWith('[')){const x=JSON.parse(raw);if(!Array.isArray(x)||x.some(v=>typeof v!=='string'))throw Error('Expected JSON string array');return x;}
 return String(raw).split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
}
function buildArgs(read=ado.input){
 const command=read('command','image');
 const words=String(command).trim()==='[]'?[]:String(command).trim().split(/\s+/).filter(Boolean);
 if(words.some(w=>!/^[a-z][a-z0-9-]*$/.test(w)))throw Error('Invalid command');
 const opts=new Map();
 for(const {name} of contract.flags){const v=read(name);if(v!==undefined&&v!==null&&v!=='')opts.set(name,v);}
 const raw=read('options');
 if(raw){const extra=JSON.parse(raw);if(!extra||Array.isArray(extra)||typeof extra!=='object')throw Error('options must be a JSON object');
 for(const [key,v] of Object.entries(extra)){
  if(!/^[a-z][a-zA-Z0-9-]*$/.test(key))throw Error('Invalid option name');
  const name=nameOf(key);if(opts.has(name))throw Error('Duplicate option: '+name);
  if(v!==null)opts.set(name,v);
 }}
 const args=[...words];
 for(const [name,v] of opts){
  const meta=native.get(name),flag=meta?.flag||flagOf(name);
  let values=Array.isArray(v)?v:(meta?.type==='strings'?array(v):[v]);
  if(meta?.type==='strings'&&values.length===0)values=[];
  if(meta?.type!=='strings'&&meta&&values.length!==1)throw Error('Expected scalar: '+name);
  for(const value of values){
   if(!['string','boolean','number'].includes(typeof value))throw Error('Invalid value: '+name);
   if(meta?.type==='bool'&&!/^(true|false)$/i.test(String(value)))throw Error('Expected true or false: '+name);
   if(meta?.type==='int'&&!/^-?\d+$/.test(String(value)))throw Error('Expected integer: '+name);
   args.push('--'+flag+'='+ (meta?.type==='bool'?String(value).toLowerCase():String(value)));
  }
 }
 const target=read('target'),positional=[...(target?[target]:[]),...array(read('arguments'))];
 if(positional.length)args.push('--',...positional);
 return {args,opts,words,positional,output:opts.get('output')};
}
function canonical(filename){
 try{return fs.realpathSync.native(filename);}catch(e){
  if(e.code!=='ENOENT')throw e;
  try{fs.lstatSync(filename);throw Error('Dangling symlink: '+filename);}catch(x){if(x.code!=='ENOENT')throw x;}
  const parent=path.dirname(filename);if(parent===filename)throw e;return path.join(canonical(parent),path.basename(filename));
 }
}
function sameFile(a,b){
 const x=canonical(a),y=canonical(b),key=v=>process.platform==='win32'?v.toLowerCase():v;
 if(key(x)===key(y))return true;
 try{const s=fs.statSync(x,{bigint:true}),t=fs.statSync(y,{bigint:true});return s.ino!==0n&&s.dev===t.dev&&s.ino===t.ino;}catch(e){if(e.code==='ENOENT')return false;throw e;}
}
function prepareReport(plan,cwd){
 if(!plan.output||String(plan.output).startsWith('plugin='))return null;
 const dest=path.resolve(cwd,String(plan.output));
 const inputs=[...plan.positional];
 for(const n of ['input','config','ignorefile','secretConfig','ignorePolicy','template','kubeconfig']){const v=plan.opts.get(n);if(typeof v==='string'&&v)inputs.push(v.replace(/^@/,''));}
 for(const input of inputs){const file=path.resolve(cwd,input);if(sameFile(dest,file))throw Error('Report must not overwrite input: '+dest);}
 fs.mkdirSync(path.dirname(dest),{recursive:true});return dest;
}
function stamp(file){if(!file)return null;try{const s=fs.statSync(file,{bigint:true});return s.isFile()?[s.dev,s.ino,s.size,s.mtimeNs,s.ctimeNs].join(':'):null;}catch(e){if(e.code==='ENOENT')return null;throw e;}}
function banner(exe,cwd){
 const result=spawnSync(exe,['--version'],{cwd,encoding:'utf8',timeout:10000,maxBuffer:1024*1024,shell:false,windowsHide:true});
 const version=result.status===0?String(result.stdout).match(/^\s*Version:\s*(\S+)/m)?.[1]:'unknown';
 const v=require('./task.json').version;
 console.log(['==================================================','Azure Pipelines Trivy Task : '+[v.Major,v.Minor,v.Patch].join('.'),'Trivy CLI                  : '+(version||'unknown'),'Node.js                    : '+process.versions.node,'Azure Pipelines Agent      : '+(process.env.AGENT_VERSION||'unknown'),'=================================================='].join('\n'));
}
async function main(){
 try{
  const cwd=ado.validDirectory(ado.input('workingDirectory',process.env.SYSTEM_DEFAULTWORKINGDIRECTORY||process.cwd()));
  const plan=buildArgs(),report=prepareReport(plan,cwd),before=stamp(report);
  const executable=locateTrivy();banner(executable,cwd);
  try{await execute(executable,plan.args,{cwd,env:process.env});}
  finally{const after=stamp(report);if(report&&after!==null&&after!==before)console.log('Report saved: '+report);else if(report)ado.issue('Report not created or updated: '+report,'warning');}
  ado.complete('Trivy concluído.');
 }catch(e){ado.failed(e);}
}
if(require.main===module)main();
module.exports={buildArgs,prepareReport,sameFile,contract,main};
