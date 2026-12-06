'use strict';
const fs=require('node:fs'),path=require('node:path');
const ado=require('./lib/ado');
const {locateTrivy,execute,probeVersion,versionBanner}=require('./lib/cli');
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
// Native StringSlice flags accept CSV records, including quoted literal commas.
// Read the emitted argument values without changing their native CLI semantics.
function csvFields(raw){
 const value=String(raw),out=[];let field='',quoted=false;
 for(let i=0;i<value.length;i++){
  const ch=value[i];
  if(ch==='"'&&quoted&&value[i+1]==='"'){field+='"';i++;continue;}
  if(ch==='"'&&(quoted||field==='')){quoted=!quoted;continue;}
  if(ch===','&&!quoted){out.push(field);field='';continue;}
  field+=ch;
 }
 if(quoted)throw Error('Unclosed quotation mark in file input CSV.');
 out.push(field);return out;
}
function reportInputs(plan,cwd){
 const inputs=[...plan.positional];
 const scalar=['input','config','ignorefile','secretConfig','ignorePolicy','template','kubeconfig'];
 for(const name of scalar){const v=plan.opts.get(name);if(typeof v==='string'&&v)inputs.push(v.replace(/^@/,''));}
 const paths=new Set(['helm-values','helm-set-file','ansible-playbook','ansible-inventory','tf-vars','cf-params','config-file-schemas']);
 for(const arg of plan.args.slice(0,plan.args.includes('--')?plan.args.indexOf('--'):plan.args.length)){
  const eq=arg.indexOf('=');if(!arg.startsWith('--')||eq<0)continue;
  const flag=arg.slice(2,eq);if(!paths.has(flag))continue;
  for(let item of csvFields(arg.slice(eq+1))){
   if(flag==='helm-set-file'){const split=item.indexOf('=');if(split<0)continue;item=item.slice(split+1);}
   // Inventory also accepts host lists; only existing local entries are files.
   if(flag==='ansible-inventory'&&!fs.existsSync(path.resolve(cwd,item)))continue;
   if(item)inputs.push(item);
  }
 }
 return inputs;
}
function prepareReport(plan,cwd){
 if(!plan.output||String(plan.output).startsWith('plugin='))return null;
 const dest=path.resolve(cwd,String(plan.output));
 const inputs=reportInputs(plan,cwd);
 for(const input of inputs){const file=path.resolve(cwd,input);if(sameFile(dest,file))throw Error('Report must not overwrite input: '+dest);}
 fs.mkdirSync(path.dirname(dest),{recursive:true});return dest;
}
function stamp(file){if(!file)return null;try{const s=fs.statSync(file,{bigint:true});return s.isFile()?[s.dev,s.ino,s.size,s.mtimeNs,s.ctimeNs].join(':'):null;}catch(e){if(e.code==='ENOENT')return null;throw e;}}
async function banner(exe,cwd){
 console.log(versionBanner([['Trivy Version',await probeVersion(exe,['--version'],{cwd})],['Trivy Path',exe],['Node.js Version',process.versions.node],['Azure Pipelines Agent',process.env.AGENT_VERSION||'unknown']]));
}
// A prepared cache is a job-scoped opt-in from the installer. Explicit cache
// or configuration inputs remain native escape hatches.
function managedEnvironment(plan, env=process.env){
 const directory=env.PITINGA_TRIVY_DB_DIR;
 if(!directory||plan.opts.has('cacheDir')||plan.opts.has('config')||env.TRIVY_CACHE_DIR||env.TRIVY_CONFIG)return env;
 const result={...env,TRIVY_CACHE_DIR:directory};
 const scans=new Set(['image','i','filesystem','fs','rootfs','repository','repo','sbom','vm','kubernetes','k8s','config']);
 if(scans.has(plan.words[0])&&!['downloadDbOnly','downloadJavaDbOnly','help','version','generateDefaultConfig'].some(n=>String(plan.opts.get(n)).toLowerCase()==='true')){
  result.TRIVY_SKIP_DB_UPDATE ??= 'true';
  result.TRIVY_SKIP_JAVA_DB_UPDATE ??= 'true';
 }
 return result;
}
async function main(){
 try{
  const cwd=ado.validDirectory(ado.input('workingDirectory',process.env.SYSTEM_DEFAULTWORKINGDIRECTORY||process.cwd()));
  const plan=buildArgs(),report=prepareReport(plan,cwd),before=stamp(report);
  if(process.env.PITINGA_TRIVY_DB_DIR&&!process.env.TRIVY_PATH)throw Error('Prepared Trivy cache requires TRIVY_PATH from TrivyInstaller in the same job.');
  const executable=path.resolve(locateTrivy());await banner(executable,cwd);
  const env=managedEnvironment(plan);
  try{await execute(executable,plan.args,{cwd,env});}
  finally{const after=stamp(report);if(report&&!require('./lib/cli').currentSignal()?.aborted&&after!==null&&after!==before)console.log('Report saved: '+report);else if(report)ado.issue('Report not created or updated: '+report,'warning');}
  ado.complete('Trivy completed.');
 }catch(e){ado.failed(e);}
}
if(require.main===module)require('./lib/cli').runTask(main);
module.exports={buildArgs,prepareReport,sameFile,contract,managedEnvironment,main};
