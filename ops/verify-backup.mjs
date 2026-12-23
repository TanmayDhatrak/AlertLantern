// Cross-language recovery rehearsal. Only synthetic records in an isolated D1 adapter.
import {build} from 'esbuild';
import {mkdirSync,mkdtempSync,writeFileSync,unlinkSync,rmdirSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';

mkdirSync('.sites-runtime',{recursive:true});
await build({entryPoints:['app/api/[...path]/route.ts'],bundle:true,format:'esm',
  platform:'node',packages:'external',outfile:'.sites-runtime/check-backup-handler.mjs',
  alias:{'cloudflare:workers':'./tests/worker-env.ts','@':'./'}});
globalThis.fetch=()=>{throw Error('External requests disabled in backup rehearsal.')};
const {GET,POST}=await import('../.sites-runtime/check-backup-handler.mjs');
async function call(path,data){
  const response=await (data?POST:GET)(new Request('https://lab.invalid/api/'+path,{
    method:data?'POST':'GET',headers:{'oai-authenticated-user-id':'restore-check','content-type':'application/json'},
    body:data?JSON.stringify(data):undefined}));
  assert.ok(response.ok,path+' failed with '+response.status);
  return response.json();
}
await call('samples',{});
const {alerts}=await call('alerts');
assert.ok(alerts.length);
await call('cases',{title:'Synthetic case',alert_id:alerts[0].id});
await call('intelligence',{type:'ip',value:'192.0.2.22',note:'Reserved documentation address'});
await call('benchmarks',{});
await call('rules',{rule:{title:'Synthetic rule',description:'',source:'windows',action:'process',when:[{field:'command',op:'contains',values:['sample'],all:false}],except:[],level:'low',technique:'',advice:''}});
await call('tokens',{name:'Must be omitted from offline recovery'});
const backup=await call('backup');
assert.equal(backup.format,'opensoc-backup-v1');
assert.equal(backup.tables.api_tokens,undefined);
const root=mkdtempSync(join(tmpdir(),'opensoc-verify-')), input=join(root,'synthetic.json'), output=join(root,'rehearsal.sqlite');
try {
  writeFileSync(input,JSON.stringify(backup),{flag:'wx',mode:0o600});
  const processResult=spawnSync('python',['-B','ops/restore.py',input,'--output',output],{encoding:'utf8'});
  assert.equal(processResult.status,0,processResult.stderr||'Python verification failed');
  const result=JSON.parse(processResult.stdout);
  assert.equal(result.restored,true);
  for(const key of ['events','cases','alerts','indicators','benchmarks','audit','custom_rules']){
    assert.ok(result.counts[key]>0);
    assert.equal(result.counts[key],backup.tables[key].length);
  }
  console.log('Verified synthetic recovery',result.counts);
} finally {
  for(const path of [output,input])try{unlinkSync(path)}catch(e){if(e.code!=='ENOENT')throw e}
  rmdirSync(root);
}
