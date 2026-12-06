'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),path=require('node:path');
const {prepareDatabase}=require('../TrivyInstaller/index');
const {managedEnvironment,buildArgs}=require('../TrivyScan/index');
const root=path.resolve('agent-a','_tool'),dir=path.join(root,'pitinga-scanner-cache','trivy');
const plan=(opts={})=>buildArgs((key,fallback)=>opts[key]??fallback??'');
test('prepare both native DBs in the agent cache and propagate native errors',async()=>{
 const calls=[];const env={TRIVY_DB_REPOSITORY:'example.invalid/db:2'};
 assert.equal(await prepareDatabase('trivy',root,async(...a)=>calls.push(a),env),dir);
 assert.equal(calls.length,2);assert.ok(calls[0][1].includes('--download-db-only'));assert.ok(calls[1][1].includes('--download-java-db-only'));
 for(const [bin,args,settings] of calls){assert.equal(bin,'trivy');assert.equal(args[args.indexOf('--cache-dir')+1],dir);assert.equal(settings.env,env);}
 await assert.rejects(()=>prepareDatabase('trivy',root,async()=>{throw Error('update failed');}),/update failed/);
 assert.notEqual(await prepareDatabase('trivy',path.resolve('agent-b','_tool'),async()=>{}),dir);
});
test('managed cache defaults, explicit options, maintenance commands and standalone mode',()=>{
 const env={PITINGA_TRIVY_DB_DIR:dir};const normal=managedEnvironment(plan(),env);
 assert.equal(normal.TRIVY_CACHE_DIR,dir);assert.equal(normal.TRIVY_SKIP_DB_UPDATE,'true');assert.equal(normal.TRIVY_SKIP_JAVA_DB_UPDATE,'true');
 assert.equal(env.TRIVY_CACHE_DIR,undefined);
 assert.equal(managedEnvironment(plan({skipDbUpdate:'false'}),env).TRIVY_SKIP_DB_UPDATE,'true'); // explicit CLI flag takes precedence
 assert.ok(plan({skipDbUpdate:'false'}).args.includes('--skip-db-update=false'));
 assert.equal(managedEnvironment(plan(),{...env,TRIVY_SKIP_DB_UPDATE:'false'}).TRIVY_SKIP_DB_UPDATE,'false');
 for(const p of [plan({cacheDir:'custom'}),plan({config:'custom.yaml'})])assert.equal(managedEnvironment(p,env),env);
 for(const p of [plan({downloadDbOnly:'true'}),plan({downloadJavaDbOnly:'true'}),plan({command:'clean'}),plan({command:'[]',version:'true'})])assert.equal(managedEnvironment(p,env).TRIVY_SKIP_DB_UPDATE,undefined);
 const standalone={PATH:'test'};assert.equal(managedEnvironment(plan(),standalone),standalone);
});
