'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { parseArguments } = require('../lib/cli');
const { releaseName, platformAsset, parseChecksum } = require('../lib/installer');
const { buildArgs } = require('../TrivyScan/index');
const { flag, escapeVso } = require('../lib/ado');
const root = path.join(__dirname, '..');

test('task manifests and Node handlers valid', () => {
  const a = JSON.parse(fs.readFileSync(path.join(root, 'TrivyInstaller/task.json')));
  const b = JSON.parse(fs.readFileSync(path.join(root, 'TrivyScan/task.json')));
  const ext = JSON.parse(fs.readFileSync(path.join(root, 'vss-extension.json')));
  assert.equal(a.execution.Node24.target, 'index.js');
  assert.deepEqual(Object.keys(a.execution), ['Node24']);
  assert.deepEqual(Object.keys(b.execution), ['Node24']);
  assert.equal(a.minimumAgentVersion, '4.265.1');
  assert.equal(b.minimumAgentVersion, '4.265.1');
  assert.equal(ext.contributions.length, 2);
  assert.notEqual(a.id, b.id);
  assert.equal(a.inputs[0].defaultValue, 'latest');
});
test('version latest and stable versions only', () => {
  assert.equal(releaseName('latest'), 'latest');
  assert.equal(releaseName('v0.76.1'), 'tags/v0.76.1');
  assert.equal(releaseName('0.76.1'), 'tags/v0.76.1');
  assert.throws(() => releaseName('latest;rm -rf /'));
});
test('correct asset naming across supported targets', () => {
  assert.equal(platformAsset('0.76.1', 'linux', 'x64'), 'trivy_0.76.1_Linux-64bit.tar.gz');
  assert.equal(platformAsset('0.76.1', 'linux', 'arm64'), 'trivy_0.76.1_Linux-ARM64.tar.gz');
  assert.equal(platformAsset('0.76.1', 'darwin', 'arm64'), 'trivy_0.76.1_macOS-ARM64.tar.gz');
  assert.equal(platformAsset('0.76.1', 'win32', 'x64'), 'trivy_0.76.1_windows-64bit.zip');
  assert.throws(() => platformAsset('0.76.1', 'win32', 'arm64'));
});
test('checksum parser requires exact filename', () => {
  const sum = 'b'.repeat(64);
  assert.equal(parseChecksum(`${sum}  trivy_0.76.1_Linux-64bit.tar.gz\n`, 'trivy_0.76.1_Linux-64bit.tar.gz'), sum);
  assert.throws(() => parseChecksum(`${sum}  wrongfile\n`, 'trivy_0.76.1_Linux-64bit.tar.gz'));
});
test('additional arguments tokenization preserves paths and quotes', () => {
  assert.deepEqual(parseArguments('--config "C:\\My Folder\\trivy.yaml" --image-src docker'),
    ['--config', 'C:\\My Folder\\trivy.yaml', '--image-src', 'docker']);
  assert.deepEqual(parseArguments("--scanners 'vuln,secret'"), ['--scanners', 'vuln,secret']);
  assert.throws(() => parseArguments('--config "foo'));
});
test('command build does not invoke a shell or interpolate target', () => {
  const vals = {command:'image',target:'registry/app:v1; echo SECRET',severity:'CRITICAL',format:'json',exitCode:'1', output:'report.json',imageSrc:'docker'};
  const read = (name, fallback = '') => vals[name] ?? fallback;
  const r = buildArgs(read, () => false);
  assert.deepEqual(r.args.slice(-2), ['--','registry/app:v1; echo SECRET']);
  assert.ok(r.args.includes('--image-src=docker'));
  assert.equal(r.args[0], 'image');
});
test('flags / exitCode validation and escapes', () => {
  assert.equal(escapeVso('abc;]'), 'abc%3B%5D');
  const vals = {command:'fs',target:'.',exitCode:'abc'};
  assert.throws(() => buildArgs((name, fallback='') => vals[name] ?? fallback, () => false));
});
 
test('GitHub Actions use only Node 24', () => {
  const workflow = fs.readFileSync(path.join(root,'.github/workflows/validate-and-package.yml'),'utf8');
  assert.match(workflow,/actions\/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1/);
  assert.match(workflow,/actions\/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce/);
  assert.match(workflow,/actions\/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9/);
  assert.match(workflow,/node-version: '24'/);
  assert.ok(Number(process.versions.node.split('.')[0]) >= 24, 'runtime Node >=24');
  assert.equal(require('../package.json').engines.node, '>=24');
  assert.equal(JSON.parse(fs.readFileSync(path.join(root,'vss-extension.json'))).version,'0.1.12');
});


test('MIT license explicitly packaged and verified without changing task handlers',()=>{
 const manifest=require('../vss-extension.json');
 assert.equal(manifest.version,'0.1.12');
 assert.equal(require('../package.json').version,manifest.version);
 assert.equal(manifest.content.license.path,'LICENSE');
 assert.ok(manifest.files.some(f=>f.path==='LICENSE'&&f.addressable===true));
 const license=fs.readFileSync(path.join(root,'LICENSE'),'utf8');
 assert.match(license,/MIT License/);
 const verify=fs.readFileSync(path.join(root,'tools/verify-vsix.js'),'utf8');
 assert.match(verify,/bytes.equals\(fs.readFileSync/);
});


test('Public 0.x.y release preserves 0.1 and task Major @0',()=>{
 const m=require('../vss-extension.json');
 assert.match(m.version,/^0\.1\.\d+$/);
 assert.equal(m.public,true);
 assert.equal(require('../package.json').version,m.version);
 for(const c of m.contributions.filter(x=>x.type==='ms.vss-distributed-task.task')){
  const task=require('../'+c.properties.name+'/task.json');
  assert.equal(task.version.Major,0);
 }
});


test('Marketplace public identity and product title',()=>{
 const manifest=require('../vss-extension.json');
 assert.equal(manifest.publisher,'pitinga');
 assert.equal(manifest.id,'azure-pipelines-tasks-trivy');
 assert.equal(manifest.name,'Trivy - Installer & Scanner');
 assert.equal(manifest.version,'0.1.12');
 assert.equal(manifest.public,true);
});

test('CI-approved GitHub Release is independent of Marketplace and never mutates published assets',()=>{
 const workflow=fs.readFileSync(path.join(root,'.github/workflows/github-release.yml'),'utf8');
 const release=fs.readFileSync(path.join(root,'.github/scripts/github-release.sh'),'utf8');
 const marketplace=fs.readFileSync(path.join(root,'.github/workflows/publish-public.yml'),'utf8');
 assert.match(workflow,/workflow_run:/);
 assert.match(workflow,/conclusion == 'success'/);
 assert.match(workflow,/contents: write/);
 assert.match(release,/gh run download/);
 assert.match(release,/gh release create/);
 assert.match(release,/never move existing tags/);
 assert.match(release,/LICENSE/);
 assert.doesNotMatch(release,/extension publish|VS_MARKETPLACE_TOKEN/);
 assert.doesNotMatch(marketplace,/gh release (create|upload|edit)/);
 assert.doesNotMatch(marketplace,/^\s+push:/m);
 assert.match(marketplace,/workflow_dispatch:/);
});

test('all contract flags are declared and map to native names; omitted flags remain absent',()=>{
 const {contract,buildArgs}=require('../TrivyScan/index');
 const manifest=require('../TrivyScan/task.json');
 for(const {name,flag,type} of contract.flags){
  assert.ok(manifest.inputs.some(x=>x.name===name));
  const value=type==='bool'?'false':type==='int'?'0':'example';
  const plan=buildArgs((n,d='')=>n===name?value:d);
  assert.ok(plan.args.includes('--'+flag+'='+value),name);
 }
 assert.deepEqual(buildArgs((n,d='')=>d).args,['image']);
});
test('generic command, lists, explicit false and positional args',()=>{
 const input={command:'vex repo download',arguments:'["repo name"]',skipDirs:'["a b","c"]',options:'{"debug":false,"futureFlag":0}'};
 const args=buildArgs((n,d='')=>input[n]??d).args;
 assert.deepEqual(args,['vex','repo','download','--skip-dirs=a b','--skip-dirs=c','--debug=false','--future-flag=0','--','repo name']);
});
test('cache hash and hard-link report protection',async()=>{
 const os=require('node:os'),crypto=require('node:crypto'),{verifiedCache}=require('../lib/installer'),{prepareReport}=require('../TrivyScan/index');
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'trivy-hardening-'));
 try{
  const bin=path.join(dir,'trivy'),mark=path.join(dir,'.verified');
  fs.writeFileSync(bin,'original');fs.writeFileSync(mark,crypto.createHash('sha256').update('original').digest('hex'));
  assert.equal(await verifiedCache(bin,mark),true);fs.writeFileSync(bin,'changed');assert.equal(await verifiedCache(bin,mark),false);
  fs.linkSync(bin,path.join(dir,'report'));
  const p=buildArgs((n,d='')=>({command:'rootfs',target:'trivy',output:'report'}[n]??d));
  assert.throws(()=>prepareReport(p,dir),/overwrite/);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

test('version banner is compact, absolute, aligned and strictly verifies installer versions',async()=>{
 const {probeVersion,versionBanner}=require('../lib/cli');
 const mock=()=>({status:0,stdout:'Version: 0.77.0\nOther details'});
 assert.equal(await probeVersion('trivy',['--version'],{expected:'0.77.0'},mock),'0.77.0');
 await assert.rejects(()=>probeVersion('trivy',['--version'],{expected:'0.77.1'},mock),/mismatch/);
 await assert.rejects(()=>probeVersion('trivy',['--version'],{expected:'0.77.0'},()=>({status:2})),/failed/);
 assert.equal(await probeVersion('trivy',['--version'],{},()=>({status:2})),'unknown');
 const file=path.resolve('trivy.exe'),lines=versionBanner([['Trivy Version','0.77.0'],['Trivy Path',file]]).split('\n');
 assert.equal(lines[0],'='.repeat(78));assert.equal(lines.at(-1),lines[0]);assert.equal(lines[1].indexOf(':'),lines[2].indexOf(':'));assert.ok(lines[2].endsWith(file));
 assert.ok(fs.readFileSync(path.join(root,'lib/installer.js'),'utf8').includes("$ProgressPreference = 'SilentlyContinue'"));
 assert.equal(require('../TrivyInstaller/task.json').author,'Abner Pitinga');
});

test('Native CSV is forwarded intact; JSON and multiline produce repeated native flags',()=>{
 const make=values=>buildArgs((key,fallback='')=>values[key]??fallback).args;
 assert.deepEqual(make({severity:'HIGH,CRITICAL',scanners:'vuln,secret'}).slice(1).sort(),['--scanners=vuln,secret','--severity=HIGH,CRITICAL'].sort());
 for(const severity of ['["HIGH","CRITICAL"]','HIGH\nCRITICAL'])assert.deepEqual(make({severity}),['image','--severity=HIGH','--severity=CRITICAL']);
 assert.ok(make({skipDirs:'"path,with,commas"'}).includes('--skip-dirs="path,with,commas"'));
 assert.deepEqual(make({arguments:'["path,with,commas"]'}),['image','--','path,with,commas']);
});
test('Existing releases must pass read-only provenance and VSIX validation before reuse',()=>{
 const script=fs.readFileSync(path.join(root,'.github/scripts/github-release.sh'),'utf8');
 const existing=script.split('if gh release view "$tag"')[1].split(/\r?\nfi\r?\n/)[0];
 assert.match(existing,/bash \.github\/scripts\/download-marketplace-vsix\.sh/);
 assert.ok(existing.indexOf('download-marketplace-vsix.sh')<existing.indexOf('exit 0'));
 assert.doesNotMatch(existing,/gh release (create|edit|upload|delete)/);
});

test('Report cannot overwrite native file list inputs; non-file Helm versions and patterns remain native',t=>{
 const os=require('node:os'),{prepareReport}=require('../TrivyScan/index');
 const cwd=fs.mkdtempSync(path.join(os.tmpdir(),'trivy-report-input-'));t.after(()=>fs.rmSync(cwd,{recursive:true,force:true}));
 fs.writeFileSync(path.join(cwd,'values.yaml'),'keep');fs.writeFileSync(path.join(cwd,'path,comma.yaml'),'keep');
 const plan=values=>buildArgs((key,fallback='')=>values[key]??fallback);
 for(const values of [{helmValues:'other.yaml,values.yaml'},{helmValues:'["other.yaml","values.yaml"]'},{helmSetFile:'key=values.yaml'},{ansiblePlaybook:'values.yaml'},{ansibleInventory:'values.yaml'},{tfVars:'values.yaml'},{cfParams:'values.yaml'},{configFileSchemas:'values.yaml'},{options:'{"helm-values":["values.yaml"]}'}]){
  assert.throws(()=>prepareReport(plan({...values,output:'values.yaml'}),cwd),/overwrite/);
 }
 assert.throws(()=>prepareReport(plan({helmValues:'"path,comma.yaml"',output:'path,comma.yaml'}),cwd),/overwrite/);
 fs.linkSync(path.join(cwd,'values.yaml'),path.join(cwd,'alias.yaml'));
 assert.throws(()=>prepareReport(plan({helmValues:'values.yaml',output:'alias.yaml'}),cwd),/overwrite/);
 assert.equal(prepareReport(plan({helmApiVersions:'apps/v1',filePatterns:'values.yaml',output:'values.yaml'}),cwd),path.join(cwd,'values.yaml'));
 assert.equal(fs.readFileSync(path.join(cwd,'values.yaml'),'utf8'),'keep');
});

test('Workflow actions use immutable full commit pins',()=>{
 const fs=require('node:fs'),path=require('node:path'),dir=path.resolve(__dirname,'../.github/workflows');
 for(const file of fs.readdirSync(dir).filter(f=>/\.ya?ml$/.test(f))){
  const source=fs.readFileSync(path.join(dir,file),'utf8');
  for(const match of source.matchAll(/^\s*(?:-\s+)?uses:\s+(actions\/[a-z-]+)@(\S+)/gm))assert.match(match[2],/^[0-9a-f]{40}$/i,file+': '+match[1]);
 }
});
